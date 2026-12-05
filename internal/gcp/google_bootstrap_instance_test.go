// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func googleBootstrapFixture(t *testing.T) (*ReadClient, string, BootstrapHostKeyTarget, string, string) {
	t.Helper()
	c, sdk := testReadClient(t, "valid", 5*time.Second)
	target, serial, instance := bootstrapSerialFixture(t)
	if err := os.MkdirAll(filepath.Join(sdk, "responses"), 0700); err != nil {
		t.Fatal(err)
	}
	scriptResponse(t, sdk, "compute_instances_describe_"+target.InstanceID, instance, 0)
	scriptResponse(t, sdk, "compute_instances_get-serial-port-output_"+target.InstanceID, serial, 0)
	return c, sdk, target, serial, instance
}

func TestGoogleBootstrapInstance(t *testing.T) {
	for _, fault := range []string{"none", "replacement", "name", "created", "status", "unknown", "duplicate", "malformed", "first denied", "denied", "absent", "cancel", "expiry", "invalid"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, target, serial, instance := googleBootstrapFixture(t)
			var legacy BootstrapHostKeyObservation
			if fault == "none" {
				var err error
				legacy, err = c.ObserveBootstrapHostKey(context.Background(), target)
				if err != nil {
					t.Fatal(err)
				}
			}
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", target.Account), identityProjectFixture, 200)
			base := r.base
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			at := fixedClock()
			c.clock = func() time.Time { return at }
			before := len(commandLog(t, sdk))
			calls, serialCalls := 0, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				if strings.HasSuffix(req.URL.Path, "/serialPort") {
					serialCalls++
					if calls != serialCalls {
						t.Fatal("serial ordering")
					}
					return inheritedRoleHTTPResponse(req, serial, http.StatusOK), nil
				}
				calls++
				if req.Method != http.MethodGet || req.URL.Path != "/compute/v1/projects/example-project/zones/us-central1-a/instances/"+target.InstanceID || req.URL.Query().Get("fields") != "id,name,creationTimestamp,status" || len(req.URL.Query()) != 1 || req.Header.Get("X-Goog-User-Project") != target.Project || serialCalls != calls-1 {
					t.Fatal("VM projection/scope/serial ordering")
				}
				body, status := instance, http.StatusOK
				if calls == 1 && fault == "first denied" {
					body, status = `{"error":{"message":"sensitive"}}`, http.StatusForbidden
				}
				if calls == 3 {
					switch fault {
					case "replacement":
						body = strings.Replace(body, target.InstanceID, "1234567890123456790", 1)
					case "name":
						body = strings.Replace(body, target.Name, "foreign-node", 1)
					case "created":
						body = strings.Replace(body, target.CreatedAt.Format(time.RFC3339Nano), target.CreatedAt.Add(time.Second).Format(time.RFC3339Nano), 1)
					case "status":
						body = strings.Replace(body, "RUNNING", "TERMINATED", 1)
					case "unknown":
						body = `{"extra":true,` + body[1:]
					case "duplicate":
						body = `{"name":"example-node",` + body[1:]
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
			})
			c.googleIdentity = r
			c.reuseIdentities()
			if fault == "invalid" {
				target.InstanceID = "0001"
			}
			got, err := c.ObserveBootstrapHostKey(ctx, target)
			if fault == "none" {
				if err != nil || !reflect.DeepEqual(got, legacy) || !got.FreshFor(target, fixedClock()) {
					t.Fatal("host key binding changed", err)
				}
			} else if err == nil || len(got.public) != 0 || got.FreshFor(target, fixedClock()) || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("unsafe host key observation", err)
			}
			if fault == "denied" || fault == "absent" || fault == "first denied" {
				source := "bootstrap original instance after serial read"
				if fault == "first denied" {
					source = "bootstrap original instance"
				}
				var re *ReadError
				if !errors.As(err, &re) || re.kind != ReadFailureProcess || re.source != source {
					t.Fatal("failure classification", err)
				}
			}
			log := strings.Join(commandLog(t, sdk)[before:], "\n")
			if strings.Contains(log, "compute instances") {
				t.Fatal("legacy VM fallback")
			}
			wantVM, wantSerial := 3, 2
			if fault == "invalid" {
				wantVM, wantSerial = 0, 0
				if log != "" {
					t.Fatal("invalid identity dispatched")
				}
			}
			if fault == "first denied" {
				wantVM, wantSerial = 1, 0
			}
			if calls != wantVM || serialCalls != wantSerial {
				t.Fatal("freshness/retry/order", calls)
			}
		})
	}
}

func TestBootstrapSerialFreshnessWithReuse(t *testing.T) {
	for _, native := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy", true: "google"}[native], func(t *testing.T) {
			c, sdk, target, serial, instance := googleBootstrapFixture(t)
			scriptResponseSequence(t, sdk, "compute_instances_get-serial-port-output_"+target.InstanceID, serial, strings.Replace(serial, target.Nonce, strings.Repeat("b", 64), 1))
			calls, serialCalls := 0, 0
			if native {
				r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", target.Account), identityProjectFixture, 200)
				base := r.base
				r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.URL.Host != "compute.googleapis.com" {
						return base.RoundTrip(req)
					}
					if strings.HasSuffix(req.URL.Path, "/serialPort") {
						serialCalls++
						body := serial
						if serialCalls == 2 {
							body = strings.Replace(serial, target.Nonce, strings.Repeat("b", 64), 1)
						}
						return inheritedRoleHTTPResponse(req, body, http.StatusOK), nil
					}
					calls++
					if req.Method != http.MethodGet || req.URL.Path != "/compute/v1/projects/example-project/zones/us-central1-a/instances/"+target.InstanceID {
						t.Fatal("unexpected VM request")
					}
					return inheritedRoleHTTPResponse(req, instance, http.StatusOK), nil
				})
				c.googleIdentity = r
			}
			c.reuseIdentities()
			got, err := c.ObserveBootstrapHostKey(context.Background(), target)
			log := strings.Join(commandLog(t, sdk), "\n")
			if !native {
				serialCalls = strings.Count(log, "compute instances get-serial-port-output")
			}
			if err == nil || len(got.public) != 0 || serialCalls != 2 || native && (calls != 2 || strings.Contains(log, "compute instances")) {
				t.Fatal("cached serial concealed changed record", err)
			}
		})
	}
}
