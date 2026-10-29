// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestGooglePowerDiskReadback(t *testing.T) {
	for _, action := range []string{"stop", "start"} {
		var legacy instancePowerReadback
		for _, native := range []bool{false, true} {
			for _, fault := range []string{"none", "late ID", "late user", "late size", "late type", "late unknown", "late denied", "operation", "invalid", "canceled"} {
				t.Run(action+"/"+map[bool]string{false: "legacy", true: "google"}[native]+"/"+fault, func(t *testing.T) {
					c, sdk, submission, expected, instance, boot, data := powerReadbackFixture(t, action)
					googlePowerOperationFixture(t, sdk, &submission)
					changed := data
					changes := map[string][2]string{"late ID": {`"id":"2002"`, `"id":"2999"`}, "late user": {"instances/example-node", "instances/foreign-node"}, "late size": {`"sizeGb":"100"`, `"sizeGb":"101"`}, "late type": {"pd-ssd", "pd-balanced"}}
					if pair, ok := changes[fault]; ok {
						changed = strings.Replace(data, pair[0], pair[1], 1)
						if changed == data {
							t.Fatal("unchanged fixture")
						}
					}
					if fault == "late unknown" {
						changed = strings.TrimSuffix(data, "}") + `,"unexpected":true}`
					}
					reader, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", expected.host.Account), identityProjectFixture, 200)
					calls, instances, operations, base := 0, 0, 0, reader.base
					reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
						if req.URL.Host != "compute.googleapis.com" {
							return base.RoundTrip(req)
						}
						if strings.Contains(req.URL.Path, "/operations/") {
							operations++
							if operations != 1 || req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/zones/us-central1-a/operations/operation-example" || req.URL.Query().Get("fields") != instanceOperationProjection || len(req.URL.Query()) != 1 || req.Header.Get("X-Goog-User-Project") != expected.host.Project || instances != 0 {
								t.Fatal("operation scope/order/retry")
							}
							if fault == "operation" {
								return inheritedRoleHTTPResponse(req, `{"error":{"message":"sensitive detail"}}`, 403), nil
							}
							return inheritedRoleHTTPResponse(req, string(submission.response), 200), nil
						}
						if strings.Contains(req.URL.Path, "/instances/") {
							instances++
							if req.Method != http.MethodGet || req.URL.Path != "/compute/v1/projects/example-project/zones/us-central1-a/instances/1001" || req.URL.Query().Get("fields") != googleInstancePower.fields() || calls != (instances-1)*2 {
								t.Fatal("power VM projection/order")
							}
							return inheritedRoleHTTPResponse(req, instance, http.StatusOK), nil
						}
						calls++
						id := expected.host.Boot.ID
						if calls%2 == 0 {
							id = expected.host.Data.ID
						}
						if calls > 4 || req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/zones/us-central1-a/disks/"+id || req.URL.Query().Get("fields") != hostDiskProjection+",sizeGb,type" || len(req.URL.Query()) != 1 {
							t.Fatal("power disk scope/order")
						}
						raw, status := boot, 200
						if calls%2 == 0 {
							raw = data
						}
						if calls == 4 {
							raw = changed
							if fault == "late denied" {
								raw, status = `{"error":{"message":"sensitive detail"}}`, 403
							}
						}
						return inheritedRoleHTTPResponse(req, raw, status), nil
					})
					if native {
						c.googleIdentity = reader
					}
					scriptResponseSequence(t, sdk, "compute_disks_describe_2002", data, changed)
					if !native && fault == "late denied" {
						scriptResponse(t, sdk, "compute_disks_describe_2002.2", "sensitive detail", 23)
					}
					if fault == "operation" {
						scriptResponse(t, sdk, "compute_operations_describe_operation-example", "sensitive detail", 23)
					}
					if fault == "invalid" {
						expected.data.SizeGiB = 0
					}
					ctx, cancel := context.WithCancel(context.Background())
					defer cancel()
					if fault == "canceled" {
						cancel()
					}
					before := len(commandLog(t, sdk))
					got, err := c.observeOriginalInstancePower(ctx, submission, expected, "123456789", fixedClock().Add(20*time.Second), time.Millisecond)
					if fault == "none" {
						if err != nil || !got.current(expected, action, fixedClock()) || !bytes.Equal(got.operation, submission.response) {
							t.Fatal("missing originalpower proof", err)
						}
						if !native {
							legacy = got
						} else if !reflect.DeepEqual(legacy, got) {
							t.Fatal("canonical power evidence changed")
						}
					} else {
						if err == nil || !got.observedAt.IsZero() || got.current(expected, action, fixedClock()) || strings.Contains(err.Error(), "sensitive") {
							t.Fatal("unsafe power proof", err)
						}
						retained := fault != "canceled" && fault != "invalid" && fault != "operation"
						if retained != bytes.Equal(got.operation, submission.response) {
							t.Fatal("original operation retention changed")
						}
					}
					want := 4
					if fault == "operation" || fault == "invalid" || fault == "canceled" {
						want = 0
					}
					if native && calls != want {
						t.Fatal("native dispatch/retry", calls, want)
					}
					op, vm, disks := powerReadbackCalls(t, sdk)
					if native && (op != 0 || disks != 0 || vm != 0) || !native && disks != want {
						t.Fatal("disk fallback or incomplete reads", disks, want)
					}
					if fault == "none" && (native && (operations != 1 || instances != 3) || !native && (op != 1 || vm != 3)) {
						t.Fatal("originalVM/operation brackets changed", op, vm)
					}
					if fault == "operation" && (native && operations != 1 || !native && op != 1 || vm != 0 || instances != 0) {
						t.Fatal("failed operation reached VM")
					}
					if (fault == "invalid" || fault == "canceled") && (len(commandLog(t, sdk)) != before || operations != 0 || instances != 0) {
						t.Fatal("invalid admission dispatched")
					}
				})
			}
		}
	}
}

func TestGooglePowerDiskPrecondition(t *testing.T) {
	for _, action := range []string{"stop", "start"} {
		t.Run(action, func(t *testing.T) {
			opposite := "start"
			if action == "start" {
				opposite = "stop"
			}
			c, sdk, submission, expected, instance, boot, data := powerReadbackFixture(t, opposite)
			target := submission.target
			target.Action = action
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", target.Account), identityProjectFixture, 200)
			calls, instances, base := 0, 0, r.base
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				if strings.Contains(req.URL.Path, "/instances/") {
					instances++
					if req.Method != http.MethodGet || req.URL.Path != "/compute/v1/projects/example-project/zones/us-central1-a/instances/1001" || req.URL.Query().Get("fields") != googleInstancePower.fields() || calls != (instances-1)*2 {
						t.Fatal("precondition VM projection/order")
					}
					return inheritedRoleHTTPResponse(req, instance, http.StatusOK), nil
				}
				calls++
				id, raw := expected.host.Boot.ID, boot
				if calls%2 == 0 {
					id, raw = expected.host.Data.ID, data
				}
				if calls > 4 || req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/zones/us-central1-a/disks/"+id || req.URL.Query().Get("fields") != hostDiskProjection+",sizeGb,type" {
					t.Fatal("precondition disk scope")
				}
				return inheritedRoleHTTPResponse(req, raw, 200), nil
			})
			c.googleIdentity = r
			got, err := c.observeOriginalInstancePowerPrecondition(context.Background(), target, expected, "123456789", fixedClock().Add(time.Hour))
			if err != nil || !got.current(target, expected, fixedClock()) || got.validUntil.After(fixedClock().Add(time.Minute)) {
				t.Fatal("precondition proof", err)
			}
			op, vm, disks := powerReadbackCalls(t, sdk)
			if op != 0 || vm != 0 || instances != 3 || disks != 0 || calls != 4 {
				t.Fatal("precondition bracket/fallback", op, vm, disks, calls)
			}
			for _, pass := range got.disks {
				if !bytes.Equal(pass[0], []byte(boot)) || !bytes.Equal(pass[1], []byte(data)) {
					t.Fatal("precondition rawdisk evidence")
				}
			}
		})
	}
}
