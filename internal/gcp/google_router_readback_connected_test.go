// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
)

func TestGoogleOriginalRouterControllerReadback(t *testing.T) {
	runApprovedStorageFactoryWithNetwork(t, nil, []string{"network-egress"}, nil, func(t *testing.T, owner *approvedDeploymentOwnership, state *storageFactorySDKState, path string) {
		result, _, err := owner.createPrerequisites(context.Background(), true, false)
		if err != nil || result.provider == nil || len(result.Router.JSON()) == 0 {
			t.Fatal("real router controller custody", err)
		}
		if err := owner.manager.Stop(context.Background()); err != nil {
			t.Fatal(err)
		}
		p, c := result.provider, owner.store.read
		raw, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(raw, state) != nil {
			t.Fatal("provider fixture")
		}
		before, _ := json.Marshal(state.Events)
		router, _ := json.Marshal(state.Router)
		baseline, err := p.verifyRouterReadbackUncached(context.Background(), p.routerSubmission, p.routerOperation)
		if err != nil || !bytes.Equal(baseline, p.routerReadback) {
			t.Fatal("legacy reference", err, p.stage)
		}
		// Dependencies retain the authentic cache created by the controller.
		// The router itself must be freshly fetched on both sides of NAT reads.
		for _, fault := range []string{"none", "late id", "late profile", "late denied", "unknown", "canceled", "late nat ip", "late nat denied", "extra nat"} {
			t.Run(fault, func(t *testing.T) {
				r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", p.routerTarget.Account), identityProjectFixture, 200)
				base, calls, natCalls := r.base, 0, 0
				r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.URL.Host != "compute.googleapis.com" {
						return base.RoundTrip(req)
					}
					if strings.HasSuffix(req.URL.Path, "/getNatIpInfo") {
						natCalls++
						if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/regions/"+p.routerTarget.Region+"/routers/"+p.routerSubmission.routerID+"/getNatIpInfo" || req.URL.RawQuery != "" {
							t.Fatal("unscoped NAT read")
						}
						var reference struct{ NATIPs json.RawMessage }
						if json.Unmarshal(baseline, &reference) != nil {
							t.Fatal("baseline NAT proof")
						}
						body, status := string(reference.NATIPs), 200
						if fault == "extra nat" {
							body = `{"result":[{"natName":"foreign-nat"}]}`
						}
						if natCalls == 2 && fault == "late nat ip" {
							body = strings.ReplaceAll(body, "203.0.113.11", "203.0.113.12")
						}
						if natCalls == 2 && fault == "late nat denied" {
							body, status = `{"error":{"message":"SYNTHETIC_SECRET"}}`, 403
						}
						return inheritedRoleHTTPResponse(req, body, status), nil
					}
					calls++
					if req.Method != http.MethodGet || req.URL.Path != "/compute/v1/projects/example-project/regions/"+p.routerTarget.Region+"/routers/"+p.routerSubmission.routerID || req.URL.Query().Get("fields") != googleOriginalRouterFields || len(req.URL.Query()) != 1 {
						t.Fatal("unscoped router read")
					}
					body, status := string(router), 200
					if calls == 2 {
						switch fault {
						case "late id":
							body = strings.Replace(body, `"id":"`+p.routerSubmission.routerID+`"`, `"id":"99999"`, 1)
						case "late profile":
							body = strings.Replace(body, "AUTO_ONLY", "MANUAL_ONLY", 1)
						case "late denied":
							body, status = `{"error":{"message":"SYNTHETIC_SECRET"}}`, 403
						}
					}
					if fault == "unknown" {
						body = `{"unknown":true,` + body[1:]
					}
					return inheritedRoleHTTPResponse(req, body, status), nil
				})
				c.googleIdentity = r
				c.reuseIdentities()
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if fault == "canceled" {
					cancel()
				}
				got, err := p.verifyRouterReadbackUncached(ctx, p.routerSubmission, p.routerOperation)
				if fault == "none" {
					if err != nil || !bytes.Equal(got, baseline) {
						t.Fatalf("canonical router proof changed %v %s\ngot %s\nwant %s", err, p.stage, got, baseline)
					}
				} else if err == nil || len(got) != 0 || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
					t.Fatal("unsafe router proof", err, p.stage)
				}
				want := 2
				if fault == "unknown" || fault == "extra nat" {
					want = 1
				}
				if fault == "canceled" {
					want = 0
				}
				wantNAT := 2
				if fault == "late id" || fault == "late profile" || fault == "late denied" || fault == "extra nat" {
					wantNAT = 1
				}
				if fault == "unknown" || fault == "canceled" {
					wantNAT = 0
				}
				if natCalls != wantNAT {
					t.Fatal("NAT reused or retried", natCalls, wantNAT)
				}
				if calls != want {
					t.Fatal("router reused or retried", calls, want)
				}
			})
		}
		c.googleIdentity = nil
		raw, err = os.ReadFile(path)
		if err != nil || json.Unmarshal(raw, state) != nil {
			t.Fatal("final provider fixture")
		}
		after, _ := json.Marshal(state.Events)
		if !bytes.Equal(before, after) {
			t.Fatal("observation mutated provider")
		}
	})
}
