// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestGooglePowerInstanceReadback(t *testing.T) {
	for _, action := range []string{"stop", "start"} {
		for _, fault := range []string{"none", "replacement", "protection", "missing protection", "machine", "state", "unknown", "unknown null", "duplicate", "malformed", "denied", "absent", "cancel", "expiry", "invalid"} {
			t.Run(action+"/"+fault, func(t *testing.T) {
				c, sdk, submission, expected, instance, boot, data := powerReadbackFixture(t, action)
				googlePowerOperationFixture(t, sdk, &submission)
				r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", expected.host.Account), identityProjectFixture, 200)
				base := r.base
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				at := fixedClock()
				c.clock = func() time.Time { return at }
				instances, disks, operations := 0, 0, 0
				r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.URL.Host != "compute.googleapis.com" {
						return base.RoundTrip(req)
					}
					if strings.Contains(req.URL.Path, "/operations/") {
						operations++
						if operations != 1 || req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/zones/us-central1-a/operations/operation-example" || req.URL.Query().Get("fields") != instanceOperationProjection || len(req.URL.Query()) != 1 || req.Header.Get("X-Goog-User-Project") != expected.host.Project || instances != 0 {
							t.Fatal("operation scope/order/retry")
						}

						return inheritedRoleHTTPResponse(req, string(submission.response), 200), nil
					}
					if strings.Contains(req.URL.Path, "/instances/") {
						instances++
						if req.Method != http.MethodGet || req.URL.Path != "/compute/v1/projects/example-project/zones/us-central1-a/instances/1001" || req.URL.Query().Get("fields") != googleInstancePower.fields() || len(req.URL.Query()) != 1 || req.Header.Get("X-Goog-User-Project") != expected.host.Project || disks != (instances-1)*2 {
							t.Fatal("VM projection/scope/bracket")
						}
						body, status := instance, http.StatusOK
						if instances == 3 {
							switch fault {
							case "replacement":
								body = strings.Replace(body, `"id":"1001"`, `"id":"9999"`, 1)
							case "protection":
								body = strings.Replace(body, `"deletionProtection":true`, `"deletionProtection":false`, 1)
							case "missing protection":
								body = strings.Replace(body, `,"deletionProtection":true`, "", 1)
							case "machine":
								body = strings.Replace(body, "e2-standard-2", "e2-standard-4", 1)
							case "state":
								body = strings.ReplaceAll(strings.ReplaceAll(body, `"status":"RUNNING"`, `"status":"STOPPING"`), `"status":"TERMINATED"`, `"status":"STOPPING"`)
							case "unknown":
								body = `{"extra":true,` + body[1:]
							case "unknown null":
								// The emulated fixture projects fields away; only the
								// official-client fake can deliver an unrequested key.
								body = strings.TrimSuffix(body, "}") + `,"futureField":null}`
							case "duplicate":
								body = `{"id":"1001",` + body[1:]
							case "malformed":
								body = `{`
							case "denied":
								body, status = `{"error":{"message":"sensitive"}}`, http.StatusForbidden
							case "absent":
								body, status = `{"error":{"message":"sensitive"}}`, http.StatusNotFound
							case "cancel":
								cancel()
							case "expiry":
								at = at.Add(time.Minute)
							}
						}
						return inheritedRoleHTTPResponse(req, body, status), nil
					}
					disks++
					id, raw := expected.host.Boot.ID, boot
					if disks%2 == 0 {
						id, raw = expected.host.Data.ID, data
					}
					if req.Method != http.MethodGet || req.URL.Path != "/compute/v1/projects/example-project/zones/us-central1-a/disks/"+id || instances != (disks-1)/2+1 {
						t.Fatal("disk scope/bracket")
					}
					return inheritedRoleHTTPResponse(req, raw, http.StatusOK), nil
				})
				c.googleIdentity = r
				c.reuseIdentities()
				before := len(commandLog(t, sdk))
				if fault == "invalid" {
					expected.data.SizeGiB = 0
				}
				got, err := c.observeOriginalInstancePower(ctx, submission, expected, "123456789", fixedClock().Add(20*time.Second), time.Millisecond)
				if fault == "none" {
					if err != nil || !got.current(expected, action, fixedClock()) || !got.observedAt.Equal(fixedClock()) {
						t.Fatal("canonical/raw power evidence changed", err)
					}
					for pass, raw := range got.instances {
						if !bytes.Equal(raw, []byte(instance)) {
							t.Fatal("raw power VM evidence changed", pass)
						}
					}
					for _, pass := range got.disks {
						if !bytes.Equal(pass[0], []byte(boot)) || !bytes.Equal(pass[1], []byte(data)) {
							t.Fatal("raw power disk evidence changed")
						}
					}
				} else if err == nil || !got.observedAt.IsZero() || got.current(expected, action, fixedClock()) || strings.Contains(err.Error(), "sensitive") {
					t.Fatal("unsafe power proof", err)
				}
				log := strings.Join(commandLog(t, sdk)[before:], "\n")
				if strings.Contains(log, "compute ") {
					t.Fatal("process VM/disk fallback")
				}
				if fault == "invalid" {
					if operations != 0 || instances != 0 || disks != 0 || log != "" || len(got.operation) != 0 {
						t.Fatal("invalid admission dispatched")
					}
				} else if operations != 1 || instances != 3 || disks != 4 || !bytes.Equal(got.operation, submission.response) {
					t.Fatal("brackets or original operation retention changed", instances, disks)
				}
			})
		}
	}
}

func TestGooglePowerInstanceProjection(t *testing.T) {
	if googleInstancePower.fields() != googleInstanceHostAttachment.fields()+",deletionProtection,machineType" || instancePowerProjection != hostInstanceProjection+",deletionProtection,machineType" {
		t.Fatal("power projection changed")
	}
}
