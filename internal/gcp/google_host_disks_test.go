// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestGoogleHostDiskMetadata(t *testing.T) {
	for _, capacity := range []bool{false, true} {
		for _, native := range []bool{false, true} {
			for _, fault := range []string{"none", "late replacement", "late user", "late malformed", "late unknown", "late duplicate", "late denied", "late capacity", "canceled", "invalid"} {
				label := map[bool]string{false: "attachment", true: "capacity"}[capacity] + "/" + map[bool]string{false: "legacy", true: "google"}[native] + "/" + fault
				t.Run(label, func(t *testing.T) {
					c, sdk, target := hostDiskReadFixture(t)
					_, instance, boot, data := hostDiskFixture(t)
					projection := hostDiskProjection
					if capacity {
						boot = capacityResponse(boot, "20", "pd-balanced")
						data = capacityResponse(data, "100", "pd-ssd")
						projection += ",sizeGb,type"
					}
					second := data
					switch fault {
					case "late replacement":
						second = strings.Replace(data, `"id":"2002"`, `"id":"2999"`, 1)
					case "late user":
						second = strings.Replace(data, "instances/example-node", "instances/foreign-node", 1)
					case "late malformed":
						second = `{`
					case "late unknown":
						second = strings.TrimSuffix(data, "}") + `,"unexpected":true}`
					case "late duplicate":
						second = strings.TrimSuffix(data, "}") + `,"id":"2002"}`
					case "late capacity":
						if capacity {
							second = strings.Replace(data, `"sizeGb":"100"`, `"sizeGb":"101"`, 1)
						} else {
							second = strings.TrimSuffix(data, "}") + `,"sizeGb":"100"}`
						}
					}
					r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", target.Account), identityProjectFixture, 200)
					calls, base := 0, r.base
					r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
						if req.URL.Host != "compute.googleapis.com" {
							return base.RoundTrip(req)
						}
						if req.URL.Path == "/compute/v1/projects/example-project/zones/us-central1-a/instances/"+target.Instance.ID {
							if req.Method != http.MethodGet || req.URL.Query().Get("fields") != googleInstanceHostAttachment.fields() || calls != 0 && calls != 2 {
								t.Fatal("VM projection/order")
							}
							return inheritedRoleHTTPResponse(req, instance, http.StatusOK), nil
						}
						calls++
						id := target.Boot.ID
						if calls%2 == 0 {
							id = target.Data.ID
						}
						if calls > 4 || req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/zones/us-central1-a/disks/"+id || req.URL.Query().Get("fields") != projection || len(req.URL.Query()) != 1 || req.Header.Get("X-Goog-User-Project") != target.Project {
							t.Fatal("disk projection/order/scope")
						}
						raw, status := boot, 200
						if calls%2 == 0 {
							raw = data
						}
						if calls == 4 {
							raw = second
							if fault == "late denied" {
								raw, status = `{"error":{"message":"sensitive detail"}}`, 403
							}
						}
						return inheritedRoleHTTPResponse(req, raw, status), nil
					})
					c.reuseIdentities()
					scriptResponse(t, sdk, "compute_disks_describe_2001", boot, 0)
					scriptResponseSequence(t, sdk, "compute_disks_describe_2002", data, second)
					if !native && fault == "late denied" {
						scriptResponse(t, sdk, "compute_disks_describe_2002.2", "sensitive detail", 23)
					}
					var legacyBinding HostDiskBinding
					var legacySnapshot []byte
					if native {
						if fault == "none" {
							binding, snapshot, err := c.observeHostDisks(context.Background(), target, capacity)
							if err != nil {
								t.Fatal("legacy baseline", err)
							}
							legacyBinding = binding
							legacySnapshot, err = json.Marshal(snapshot)
							if err != nil {
								t.Fatal(err)
							}
						}
						c.googleIdentity = r
					}
					ctx, cancel := context.WithCancel(context.Background())
					defer cancel()
					if fault == "canceled" {
						cancel()
					}
					if fault == "invalid" {
						target.Data.ID = "0"
					}
					before := len(commandLog(t, sdk))
					got, snapshot, err := c.observeHostDisks(ctx, target, capacity)
					if fault == "none" {
						canonical, e := json.Marshal(snapshot)
						if e != nil {
							t.Fatal(e)
						}
						if err != nil || got.ObservedAt().IsZero() || got.Target() != target {
							t.Fatal("missing host binding", err)
						}
						if native && (got != legacyBinding || !bytes.Equal(canonical, legacySnapshot)) {
							t.Fatal("binding/snapshot compatibility")
						}
					} else if err == nil || !got.ObservedAt().IsZero() || !reflect.DeepEqual(snapshot, hostDiskSnapshot{}) || strings.Contains(err.Error(), "sensitive") {
						t.Fatal("unsafe evidence", err)
					}
					if fault == "late denied" {
						var readErr *ReadError
						if !errors.As(err, &readErr) || readErr.kind != ReadFailureProcess || readErr.source != "host disk incarnation" {
							t.Fatal("error classification changed", err)
						}
					}
					want := 4
					if fault == "canceled" || fault == "invalid" {
						want = 0
					}
					if native && calls != want {
						t.Fatal("native freshness/retry", calls, want)
					}
					log := strings.Join(commandLog(t, sdk)[before:], "\n")
					if native && (strings.Contains(log, "compute disks describe") || strings.Contains(log, "compute instances describe")) || !native && strings.Count(log, "compute disks describe") != want {
						t.Fatal("fallback or cached disk read")
					}
					if want == 0 && log != "" {
						t.Fatal("invalid target dispatched")
					}
				})
			}
		}
	}
}

func TestGoogleDiskProjectionAdmission(t *testing.T) {
	target := googleOriginalDiskTarget{googleIdentityTarget{"operator@example.com", "example-project", "123456789"}, "us-central1-a", "2001"}
	req, _ := http.NewRequest("GET", "https://compute.googleapis.com"+target.path(), nil)
	transport := &googleOriginalDiskHTTP{target: target, kind: googleDiskReadKind(255), base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("invalid projection dispatched"); return nil, nil })}
	if _, err := transport.RoundTrip(req); err == nil {
		t.Fatal("unknown projection accepted")
	}
	for _, capacity := range []bool{false, true} {
		r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
		calls, base := 0, r.base
		r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.Host == "compute.googleapis.com" {
				calls++
				t.Fatal("invalid target dispatched")
			}
			return base.RoundTrip(req)
		})
		c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
		raw, err := c.readHostDiskMetadata(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", zone: "us-central1-a"}, "example-disk", capacity)
		if err == nil || len(raw) != 0 || calls != 0 {
			t.Fatal("name fallback")
		}
	}
}
