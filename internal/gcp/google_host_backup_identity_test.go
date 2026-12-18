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

func TestGoogleHostBackupInstance(t *testing.T) {
	for _, fault := range []string{"none", "replacement", "scope", "account", "missing", "unknown", "duplicate", "malformed", "denied", "absent", "cancel", "expiry", "invalid"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, target, writer, raw := hostBackupFixture(t)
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
			before := len(commandLog(t, sdk))
			calls, accountCalls := 0, 0
			accountRaw, err := json.Marshal(writer)
			if err != nil {
				t.Fatal(err)
			}
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "iam.googleapis.com" {
					accountCalls++
					if req.Method != http.MethodGet || req.URL.Path != "/v1/projects/example-project/serviceAccounts/"+writer.UniqueID || req.URL.Query().Get("fields") != googleIAMAccountProjection || calls != accountCalls {
						t.Fatal("numeric writer request or ordering")
					}
					return inheritedRoleHTTPResponse(req, string(accountRaw), http.StatusOK), nil
				}
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if req.Method != http.MethodGet || req.URL.Path != "/compute/v1/projects/example-project/zones/us-central1-a/instances/1001" || req.URL.Query().Get("fields") != googleInstanceHostBackup.fields() || len(req.URL.Query()) != 1 || req.Header.Get("X-Goog-User-Project") != target.Project || accountCalls != calls-1 {
					t.Fatal("instance request or VM/account ordering")
				}
				body, status := raw, http.StatusOK
				if calls == 2 {
					switch fault {
					case "replacement":
						body = strings.Replace(body, `"id":"1001"`, `"id":"9999"`, 1)
					case "scope":
						body = strings.Replace(body, "https://www.googleapis.com/auth/cloud-platform", "https://www.googleapis.com/auth/devstorage.read_only", 1)
					case "account":
						body = strings.Replace(body, writer.Email, "foreign@example-project.iam.gserviceaccount.com", 1)
					case "missing":
						body = strings.Replace(body, `"serviceAccounts":`, `"missing":`, 1)
					case "unknown":
						body = `{"extra":true,` + body[1:]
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
			})
			c.googleIdentity = r
			c.reuseIdentities()
			if fault == "invalid" {
				target.Instance.ID = "example-node"
			}
			got, err := c.ObserveHostBackupIdentity(ctx, target, writer)
			if fault == "none" {
				if err != nil || got != legacy {
					t.Fatal("canonical identity/hash changed", err)
				}
			} else if err == nil || got != (HostBackupIdentity{}) || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("unsafe evidence", err)
			}
			if fault == "denied" || fault == "absent" {
				var re *ReadError
				if !errors.As(err, &re) || re.kind != ReadFailureProcess || re.source != "host PBM service account attachment" {
					t.Fatal("failure classification", err)
				}
			}
			log := strings.Join(commandLog(t, sdk)[before:], "\n")
			if strings.Contains(log, "compute instances describe") || strings.Contains(log, "iam service-accounts describe") {
				t.Fatal("legacy VM/account fallback")
			}
			if fault == "invalid" {
				if calls != 0 || accountCalls != 0 || log != "" {
					t.Fatal("invalid identity dispatched")
				}
			} else if calls != 2 {
				t.Fatal("VM read freshness/retry", calls)
			}
			if fault == "none" && accountCalls != 2 {
				t.Fatal("missing repeated numeric account read")
			}
		})
	}
}

func TestGoogleHostBackupProjection(t *testing.T) {
	fields := googleInstanceHostBackup.fields()
	if fields != googleInstanceHostAttachment.fields()+",serviceAccounts(email,scopes)" || hostBackupIdentityProjection != hostInstanceProjection+",serviceAccounts[].email,serviceAccounts[].scopes" {
		t.Fatal("backup projection changed")
	}
}

func TestHostBackupIdentityRejectsLateWriterWithReuse(t *testing.T) {
	for _, native := range []bool{false, true} {
		for _, fault := range []string{"replacement", "disabled", "etag"} {
			t.Run(map[bool]string{false: "legacy", true: "google"}[native]+"/"+fault, func(t *testing.T) {
				c, sdk, target, writer, vm := hostBackupFixture(t)
				changed := writer
				switch fault {
				case "replacement":
					changed.UniqueID = "123456789012345678902"
				case "disabled":
					changed.Disabled = true
				case "etag":
					changed.Etag = "changed-etag"
				}
				first, err := json.Marshal(writer)
				if err != nil {
					t.Fatal(err)
				}
				second, err := json.Marshal(changed)
				if err != nil {
					t.Fatal(err)
				}
				scriptResponseSequence(t, sdk, "iam_service-accounts_describe_"+writer.UniqueID, string(first), string(second))
				calls, accountCalls := 0, 0
				if native {
					r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", target.Account), identityProjectFixture, 200)
					base := r.base
					r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
						if req.URL.Host == "iam.googleapis.com" {
							accountCalls++
							if req.Method != http.MethodGet || req.URL.Path != "/v1/projects/example-project/serviceAccounts/"+writer.UniqueID || calls != accountCalls {
								t.Fatal("unexpected writer request or order")
							}
							body := string(first)
							if accountCalls == 2 {
								body = string(second)
							}
							return inheritedRoleHTTPResponse(req, body, http.StatusOK), nil
						}
						if req.URL.Host != "compute.googleapis.com" {
							return base.RoundTrip(req)
						}
						calls++
						if req.Method != http.MethodGet || req.URL.Path != "/compute/v1/projects/example-project/zones/us-central1-a/instances/1001" {
							t.Fatal("unexpected VM request")
						}
						return inheritedRoleHTTPResponse(req, vm, http.StatusOK), nil
					})
					c.googleIdentity = r
				}
				c.reuseIdentities()
				before := len(commandLog(t, sdk))
				proof, err := c.ObserveHostBackupIdentity(context.Background(), target, writer)
				if err == nil || proof != (HostBackupIdentity{}) {
					t.Fatal("cached writer concealed late change")
				}
				log := strings.Join(commandLog(t, sdk)[before:], "\n")
				if !native && strings.Count(log, "iam service-accounts describe "+writer.UniqueID+" ") != 2 || native && (calls != 2 || accountCalls != 2 || strings.Contains(log, "compute instances describe") || strings.Contains(log, "iam service-accounts describe")) {
					t.Fatal("missing fresh original identity reads")
				}
			})
		}
	}
}
