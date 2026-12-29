// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestGoogleHostBackupAccount(t *testing.T) {
	for _, fault := range []string{"none", "replacement", "disabled", "etag", "unknown", "duplicate", "malformed", "denied", "absent", "quota", "transient", "cancel", "expiry", "invalid"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, target, writer, vm := hostBackupFixture(t)
			legacy, err := c.ObserveHostBackupIdentity(context.Background(), target, writer)
			if err != nil {
				t.Fatal(err)
			}
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", target.Account), identityProjectFixture, 200)
			base := r.base
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			at := fixedClock()
			c.clock = func() time.Time { return at }
			vmCalls, calls := 0, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "compute.googleapis.com" {
					vmCalls++
					if req.Method != http.MethodGet || req.URL.Path != "/compute/v1/projects/example-project/zones/us-central1-a/instances/1001" || calls != vmCalls-1 {
						t.Fatal("VM request/order")
					}
					return inheritedRoleHTTPResponse(req, vm, http.StatusOK), nil
				}
				if req.URL.Host != "iam.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				q := req.URL.Query()
				if req.Method != http.MethodGet || req.URL.Path != "/v1/projects/example-project/serviceAccounts/"+writer.UniqueID || q.Get("fields") != googleIAMAccountProjection || q.Get("alt") != "json" || q.Get("prettyPrint") != "false" || len(q) != 3 || req.Header.Get("X-Goog-User-Project") != target.Project || vmCalls != calls {
					t.Fatal("numeric account request/scope/order")
				}
				observed := writer
				if calls == 2 {
					switch fault {
					case "replacement":
						observed.UniqueID = "123456789012345678902"
					case "disabled":
						observed.Disabled = true
					case "etag":
						observed.Etag = "changed-etag"
					case "cancel":
						cancel()
					case "expiry":
						at = at.Add(time.Minute)
					}
				}
				encoded, e := json.Marshal(observed)
				if e != nil {
					t.Fatal(e)
				}
				body, status := string(encoded), http.StatusOK
				if calls == 2 {
					switch fault {
					case "unknown":
						body = `{"extra":true,` + body[1:]
					case "duplicate":
						body = `{"etag":"fictional-etag",` + body[1:]
					case "malformed":
						body = `{`
					case "denied":
						body, status = `{"error":{"message":"sensitive"}}`, http.StatusForbidden
					case "absent":
						body, status = `{"error":{"message":"sensitive"}}`, http.StatusNotFound
					case "quota":
						body, status = `{"error":{"message":"sensitive"}}`, http.StatusTooManyRequests
					case "transient":
						body, status = `{"error":{"message":"sensitive"}}`, http.StatusServiceUnavailable
					}
				}
				return inheritedRoleHTTPResponse(req, body, status), nil
			})
			c.googleIdentity = r
			c.reuseIdentities()
			before := len(commandLog(t, sdk))
			if fault == "invalid" {
				writer.UniqueID = "example-writer"
			}
			got, err := c.ObserveHostBackupIdentity(ctx, target, writer)
			if fault == "none" {
				if err != nil || got != legacy {
					t.Fatal("canonical identity/hash changed", err)
				}
			} else if err == nil || got != (HostBackupIdentity{}) || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("unsafe evidence", err)
			}
			if fault == "denied" || fault == "absent" || fault == "quota" || fault == "transient" {
				var re *ReadError
				if !errors.As(err, &re) || re.kind != ReadFailureProcess || re.source != iamSchemaServiceAccountDescribe {
					t.Fatal("failure classification", err)
				}
			}
			log := strings.Join(commandLog(t, sdk)[before:], "\n")
			if strings.Contains(log, "compute instances describe") || strings.Contains(log, "iam service-accounts describe") {
				t.Fatal("legacy fallback")
			}
			if fault == "invalid" {
				if calls != 0 || vmCalls != 0 || log != "" {
					t.Fatal("invalid numeric identity dispatched")
				}
			} else if calls != 2 || vmCalls != 2 {
				t.Fatal("freshness/retry", calls, vmCalls)
			}
		})
	}
}

func TestGoogleHostBackupAccountProjectionAdmission(t *testing.T) {
	target := googleDeploymentIdentityTarget{googleIdentityTarget{"operator@example.com", "example-project", "123456789"}, "123456789012345678901"}
	req, _ := http.NewRequest(http.MethodGet, "https://iam.googleapis.com/v1/"+target.name(), nil)
	transport := &googleDeploymentIdentityHTTP{target: target, kind: googleNumericIdentityKind(255), base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unknown projection dispatched"); return nil, nil })}
	if _, err := transport.RoundTrip(req); err == nil {
		t.Fatal("unknown projection accepted")
	}
	if googleNumericIdentityProvisioned.fields() != googleDeploymentIdentityProjection || googleNumericIdentityHostBackup.fields() != "email,name,projectId,uniqueId,disabled,etag" {
		t.Fatal("identity projection changed")
	}
}
