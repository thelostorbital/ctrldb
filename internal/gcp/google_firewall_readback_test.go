// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func originalFirewallFixture(t *testing.T) (firewallSubmission, []byte, []byte) {
	t.Helper()
	target, op, raw, at := firewallTargetFixture(t)
	submission, err := parseFirewallSubmission(op, target, at, at.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	return submission, raw, op
}

func TestGoogleOriginalFirewallCanonicalAndFresh(t *testing.T) {
	var baseline []byte
	for _, native := range []bool{false, true} {
		for _, fault := range []string{"none", "late ID", "late source range", "late logging", "late unknown", "late duplicate", "late malformed", "late denied", "dependencies", "expired", "canceled"} {
			t.Run(map[bool]string{false: "legacy", true: "google"}[native]+"/"+fault, func(t *testing.T) {
				s, good, op := originalFirewallFixture(t)
				second := string(good)
				switch fault {
				case "late ID":
					second = strings.Replace(second, `"id":"7001"`, `"id":"7999"`, 1)
				case "late source range":
					second = strings.Replace(second, "35.235.240.0/20", "0.0.0.0/0", 1)
				case "late logging":
					second = strings.Replace(second, `"enable":true`, `"enable":false`, 1)
				case "late unknown":
					second = strings.TrimSuffix(second, "}") + `,"unknown":true}`
				case "late duplicate":
					second = strings.TrimSuffix(second, "}") + `,"id":"7001"}`
				case "late malformed":
					second = `{`
				}
				calls := 0
				r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", s.target.Account), identityProjectFixture, 200)
				base := r.base
				r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.URL.Host != "compute.googleapis.com" {
						return base.RoundTrip(req)
					}
					calls++
					if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/global/firewalls/7001" || req.URL.Query().Get("fields") != provisionedFirewallFields || len(req.URL.Query()) != 1 || req.Header.Get("X-Goog-User-Project") != "example-project" || req.Header.Get("Authorization") != "Bearer fictional-access" || calls > 2 {
						t.Fatal("firewall request scope or dispatch count changed")
					}
					body, status := string(good), 200
					if calls == 2 {
						body = second
						if fault == "late denied" {
							body, status = `{"error":{"message":"sensitive detail"}}`, 403
						}
					}
					return inheritedRoleHTTPResponse(req, body, status), nil
				})
				var c *ReadClient
				var sdk string
				var runtime sdkRuntime
				if native {
					c, runtime, sdk = googleSnapshotClientFixture(t, r)
				} else {
					c, sdk = testReadClient(t, "valid", 5*time.Second)
					if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
						t.Fatal(err)
					}
					installIdentitySnapshotSDK(t, c, sdk, "")
					var runtimeErr error
					runtime, runtimeErr = discoverSDKRuntime(context.Background(), c.boundary, c.identitySnapshotRequest())
					if runtimeErr != nil {
						t.Fatal(runtimeErr)
					}
				}
				c.reuseIdentities()
				scriptResponseSequence(t, sdk, "compute_firewall-rules_describe_7001", string(good), second)
				// Deny only the second observation on both transports.
				if !native && fault == "late denied" {
					scriptResponse(t, sdk, "compute_firewall-rules_describe_7001.2", "denied", 23)
				}
				p := &approvedPrivateNetwork{until: fixedClock().Add(time.Minute), owner: &approvedDeploymentOwnership{store: &deploymentLockStore{read: c, runtime: runtime}, storage: approvedDeploymentStorage{gate: &approvedDeploymentStorageGate{guard: deploymentDeletionGuardRequest{ProjectNumber: "123456789"}}}}}
				// Exercise the existing verified-dependency reuse boundary. Removing
				// its entry below forces the real dependency custody rejection.
				dependencies := []byte(`{"originalRouter":"verified"}`)
				p.checks.entries = map[string]dependencyCheck{"firewall": {raw: dependencies, at: fixedClock(), mutations: mutationVersion(firewallKinds)}}
				if fault == "dependencies" {
					p.checks.entries = nil
				}
				if fault == "expired" {
					p.until = fixedClock()
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if fault == "canceled" {
					cancel()
				}
				proof, err := p.verifyFirewallReadback(ctx, s, op)
				if (err == nil) != (fault == "none") || (err != nil && (len(proof) != 0 || strings.Contains(err.Error(), "sensitive"))) {
					t.Fatal("firewall readback decision changed", err)
				}
				if fault == "none" {
					var operation networkSubmissionWire
					_ = json.Unmarshal(op, &operation)
					canonical, matchErr := matchProvisionedFirewall(good, s, operation)
					wanted, _ := json.Marshal(struct {
						Firewall, Dependencies json.RawMessage
					}{canonical, dependencies})
					if matchErr != nil || !bytes.Equal(wanted, proof) {
						t.Fatal("canonical proof changed")
					}
					if !native {
						baseline = proof
					} else if !bytes.Equal(baseline, proof) {
						t.Fatal("transport changed proof bytes")
					}
				}
				want := 2
				if fault == "expired" || fault == "canceled" || fault == "dependencies" {
					want = 0
				}
				log := strings.Join(providerCommandLog(t, sdk), "\n")
				if native {
					if calls != want || strings.Contains(log, "compute firewall-rules describe") {
						t.Fatal("fresh reads or no-fallback boundary changed", calls, want)
					}
				} else {
					if strings.Count(log, "compute firewall-rules describe 7001") != want {
						t.Fatal("legacy freshness changed", log)
					}
				}
			})
		}
	}
}

func TestGoogleOriginalFirewallFailuresAndAdmission(t *testing.T) {
	for _, fault := range []string{"403", "404", "429", "503", "oversized", "identity", "project number", "name selector", "deadline", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			user := identityUserFixture
			if fault == "identity" {
				user = strings.ReplaceAll(user, "operator@", "foreign@")
			}
			r, _ := identityReaderFixture(t, user, identityProjectFixture, 200)
			calls, base := 0, r.base
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if fault == "deadline" {
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				code := map[string]int{"403": 403, "404": 404, "429": 429, "503": 503}[fault]
				body := `{"error":{"message":"sensitive detail"}}`
				if fault == "oversized" {
					code, body = 200, strings.Repeat(" ", int(readStdoutLimit)+1)
				}
				return inheritedRoleHTTPResponse(req, body, code), nil
			})
			c := &ReadClient{googleIdentity: r, commandTimeout: 100 * time.Millisecond, clock: fixedClock}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			id := "7001"
			if fault == "project number" {
				common.projectNumber = "987654321"
			}
			if fault == "name selector" {
				id = "example-firewall"
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			raw, err := c.readOriginalFirewall(ctx, common, id)
			want := 1
			if fault == "identity" || fault == "project number" || fault == "name selector" || fault == "canceled" {
				want = 0
			}
			if err == nil || len(raw) != 0 || calls != want || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("unsafe/retried firewall observation", err, calls)
			}
		})
	}
}

func TestGoogleOriginalFirewallCapability(t *testing.T) {
	target := googleOriginalFirewallTarget{Identity: googleIdentityTarget{"operator@example.com", "example-project", "123456789"}, ID: "7001"}
	for _, fault := range []string{"host", "project", "name", "query", "conditional", "method", "body", "scheme", "fragment", "user", "host override"} {
		t.Run(fault, func(t *testing.T) {
			req, _ := http.NewRequest("GET", "https://compute.googleapis.com"+target.path(), nil)
			switch fault {
			case "host":
				req.URL.Host = "other.invalid"
			case "project":
				req.URL.Path = strings.Replace(req.URL.Path, "example-project", "foreign-project", 1)
			case "name":
				req.URL.Path = strings.Replace(req.URL.Path, "7001", "example-firewall", 1)
			case "query":
				req.URL.RawQuery = "fields=name"
			case "conditional":
				req.Header.Set("If-None-Match", "etag")
			case "method":
				req.Method = "DELETE"
			case "body":
				req.Body = io.NopCloser(strings.NewReader("{}"))
			case "scheme":
				req.URL.Scheme = "http"
			case "fragment":
				req.URL.Fragment = "extra"
			case "user":
				req.URL, _ = req.URL.Parse("https://other@compute.googleapis.com" + target.path())
			case "host override":
				req.Host = "other.invalid"
			}
			transport := &googleOriginalFirewallHTTP{target: target, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unsafe capability dispatched"); return nil, nil })}
			if _, err := transport.RoundTrip(req); err == nil {
				t.Fatal("unsafe capability accepted")
			}
		})
	}
}
