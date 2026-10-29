// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGoogleSubmittedNetworkOperationBrackets(t *testing.T) {
	for _, fault := range []string{"none", "first denied", "late id", "late target", "late name", "late denied", "late malformed", "late cancel", "late expiry", "network denied", "second network drift", "third network drift", "tampered"} {
		t.Run(fault, func(t *testing.T) {
			s, op, network := submittedNetworkFixture(t)
			routes := strings.ReplaceAll(networkRoutesFixture(), "ctrldb-test-vpc", s.networkName)
			routes = strings.ReplaceAll(routes, fixedClock().Format(time.RFC3339Nano), s.receivedAt.Add(-time.Second).Format(time.RFC3339Nano))
			makeClient := func() (*ReadClient, string) {
				c, sdk := testReadClient(t, "valid", 30*time.Second)
				c.evidenceTTL = 30 * time.Second
				if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
					t.Fatal(err)
				}
				scriptResponseSequence(t, sdk, "compute_operations_describe_operation-example", op, op)
				scriptResponseSequence(t, sdk, "compute_networks_describe_2001", network, network, network)
				scriptResponseSequence(t, sdk, "compute_routes_list", routes, routes)
				return c, sdk
			}
			legacy, _ := makeClient()
			expected, err := legacy.observeSubmittedNetwork(context.Background(), s)
			if err != nil {
				t.Fatal("legacy reference", err)
			}
			c, sdk := makeClient()
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", s.target.Account), identityProjectFixture, 200)
			base, calls, networkCalls := r.base, 0, 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			now := fixedClock()
			c.clock = func() time.Time { return now }
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				if strings.Contains(req.URL.Path, "/networks/") {
					networkCalls++
					if req.Method != http.MethodGet || req.URL.Path != "/compute/v1/projects/example-project/global/networks/2001" || req.URL.Query().Get("fields") != googleOriginalNetworkFields {
						t.Fatal("wrong numeric network request")
					}
					raw, status := network, 200
					if fault == "network denied" {
						status = 403
						raw = `{"error":{"message":"SYNTHETIC_SECRET"}}`
					}
					if (fault == "second network drift" && networkCalls == 2) || (fault == "third network drift" && networkCalls == 3) {
						raw = strings.Replace(raw, `"id":"2001"`, `"id":"2999"`, 1)
					}
					return inheritedRoleHTTPResponse(req, raw, status), nil
				}
				calls++
				if req.Method != http.MethodGet || req.URL.Path != "/compute/v1/projects/example-project/global/operations/operation-example" || req.URL.Query().Get("fields") != submittedNetworkOperationFields {
					t.Fatal("wrong operation request")
				}
				raw, status := op, 200
				if calls == 1 && fault == "first denied" {
					status = 403
				}
				if calls == 2 {
					switch fault {
					case "late id":
						raw = strings.Replace(raw, `"id":"3001"`, `"id":"3999"`, 1)
					case "late target":
						raw = strings.Replace(raw, `"targetId":"2001"`, `"targetId":"2999"`, 1)
					case "late name":
						raw = strings.ReplaceAll(raw, "operation-example", "operation-foreign")
					case "late denied":
						status = 403
					case "late malformed":
						raw = "{"
					case "late cancel":
						cancel()
					case "late expiry":
						now = now.Add(c.evidenceTTL)
					}
				}
				if status != 200 {
					raw = `{"error":{"message":"SYNTHETIC_SECRET"}}`
				}
				return inheritedRoleHTTPResponse(req, raw, status), nil
			})
			c.googleIdentity = r
			c.reuseIdentities()
			if fault == "tampered" {
				s.operationName = "operation-foreign"
			}
			got, err := c.observeSubmittedNetwork(ctx, s)
			if fault == "none" {
				if err != nil || !bytes.Equal(got.operation, expected.operation) || !bytes.Equal(got.network, expected.network) || len(got.routes) != 1 || got.routes[0] != expected.routes[0] || got.projectNumber != expected.projectNumber || !got.observedAt.Equal(expected.observedAt) || !got.validUntil.Equal(expected.validUntil) {
					t.Fatal("canonical readback changed", err)
				}
			} else {
				if err == nil || !got.observedAt.IsZero() || !got.validUntil.IsZero() || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
					t.Fatal("unsafe readback", err)
				}
				if fault != "first denied" && fault != "tampered" && !bytes.Equal(got.operation, expected.operation) {
					t.Fatal("original completed evidence lost")
				}
			}
			want := 2
			if fault == "first denied" || fault == "network denied" || strings.Contains(fault, "network drift") {
				want = 1
			}
			if fault == "tampered" {
				want = 0
			}
			if calls != want {
				t.Fatal("operation cache/retry", calls)
			}
			wantNetworks := 3
			if fault == "first denied" || fault == "tampered" {
				wantNetworks = 0
			}
			if fault == "network denied" {
				wantNetworks = 1
			}
			if fault == "second network drift" {
				wantNetworks = 2
			}
			if networkCalls != wantNetworks {
				t.Fatal("network observations reused", networkCalls)
			}
			log := strings.Join(commandLog(t, sdk), "\n")
			if strings.Contains(log, "operations describe") || strings.Contains(log, "networks describe") || strings.Contains(log, " create ") || strings.Contains(log, " delete ") {
				t.Fatal("fallback or mutation")
			}
			if fault == "tampered" && log != "" {
				t.Fatal("tampered submission dispatched")
			}
		})
	}
}
