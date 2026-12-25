// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"net/http"
	"strings"
	"testing"
)

func TestGoogleFirewallWorkloadsPages(t *testing.T) {
	for _, rows := range []string{`[]`, `[{}]`, `[{"id":"0"}]`, `[{"id":"18446744073709551615","networkInterfaces":[{"network":"https://www.googleapis.com/compute/v1/projects/example-project/global/networks/example-network"},{}]}]`} {
		t.Run(rows, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base, calls := r.base, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/aggregated/instances" || req.URL.Query().Get("fields") != "items/*(instances(id,networkInterfaces(network)),warning(code)),nextPageToken,warning(code),unreachables" || req.URL.Query().Has("filter") || req.URL.Query().Get("maxResults") != "500" || req.URL.Query().Has("returnPartialSuccess") || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("unsafe dependency request")
				}
				if calls == 1 {
					return inheritedRoleHTTPResponse(req, `{"items":{"zones/us-east1-ai1a":{"warning":{"code":"NO_RESULTS_ON_PAGE"}}},"nextPageToken":"second"}`, 200), nil
				}
				if calls != 2 || req.URL.Query().Get("pageToken") != "second" {
					t.Fatal("pagination or retry")
				}
				return inheritedRoleHTTPResponse(req, `{"items":{"zones/us-central1-a":{"instances":`+rows+`}}}`, 200), nil
			})
			raw, err := r.firewallWorkloads(context.Background(), googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"})
			var got, want []json.RawMessage
			if err != nil || json.Unmarshal(raw, &got) != nil || json.Unmarshal([]byte(rows), &want) != nil || len(got) != len(want) || calls != 2 {
				t.Fatal("lost dependency rows", err, calls)
			}
			if len(got) > 0 {
				a, _ := json.Marshal(got[0])
				b, _ := json.Marshal(want[0])
				if string(a) != string(b) {
					t.Fatal("changed id representation")
				}
			}
			if emptyNetworkInventory(raw) != (rows == `[]`) {
				t.Fatal("blocking row became absence")
			}
		})
	}
}

func TestGoogleFirewallWorkloadsRejectPartial(t *testing.T) {
	for _, fault := range []string{"null", "unknown", "case", "duplicate", "scope", "unreachable", "warning", "contradiction", "row null", "row field", "denied", "quota", "late denied", "cycle", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base, calls := r.base, 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				body, status := `{}`, 200
				switch fault {
				case "null":
					body = `{"items":null}`
				case "unknown":
					body = `{"unexpected":[]}`
				case "case":
					body = `{"Items":{}}`
				case "duplicate":
					body = `{"items":{},"items":{}}`
				case "scope":
					body = `{"items":{"regions/us-central1":{}}}`
				case "unreachable":
					body = `{"unreachables":["us-east1"]}`
				case "warning":
					body = `{"warning":{"code":"UNKNOWN"}}`
				case "contradiction":
					body = `{"items":{"zones/us-east1-b":{"instances":[{}],"warning":{"code":"NO_RESULTS_ON_PAGE"}}}}`
				case "row null":
					body = `{"items":{"zones/us-east1-b":{"instances":[null]}}}`
				case "row field":
					body = `{"items":{"zones/us-east1-b":{"instances":[{"name":"x"}]}}}`
				case "denied":
					status = 403
					body = `{"error":{"message":"SYNTHETIC_SECRET"}}`
				case "quota":
					status = 429
				case "late denied":
					if calls == 1 {
						body = `{"nextPageToken":"second"}`
					} else {
						status = 403
					}
				case "cycle":
					body = `{"nextPageToken":"same"}`
				case "cancel":
					cancel()
					return nil, ctx.Err()
				}
				return inheritedRoleHTTPResponse(req, body, status), nil
			})
			raw, err := r.firewallWorkloads(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"})
			want := 1
			if fault == "late denied" || fault == "cycle" {
				want = 2
			}
			if err == nil || len(raw) != 0 || calls != want || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("unsafe absence or retry", err, calls)
			}
		})
	}
}

func TestGoogleFirewallWorkloadsCapability(t *testing.T) {
	for _, fault := range []string{"method", "host", "path", "filter", "partial", "fields", "conditional", "page size", "duplicate"} {
		t.Run(fault, func(t *testing.T) {
			req, err := http.NewRequest("GET", "https://compute.googleapis.com/compute/v1/projects/example-project/aggregated/instances", nil)
			if err != nil {
				t.Fatal(err)
			}
			q := req.URL.Query()
			q.Set("maxResults", "500")
			switch fault {
			case "method":
				req.Method = "POST"
			case "host":
				req.URL.Host = "foreign.example"
			case "path":
				req.URL.Path = "/compute/v1/projects/foreign-project/aggregated/instances"
			case "filter":
				q.Set("filter", "network eq .* ")
			case "partial":
				q.Set("returnPartialSuccess", "true")
			case "fields":
				q.Set("fields", "items")
			case "conditional":
				req.Header.Set("If-None-Match", "etag")
			case "page size":
				q.Set("maxResults", "1")
			case "duplicate":
				q.Add("maxResults", "500")
			}
			req.URL.RawQuery = q.Encode()
			transport := &googleFirewallWorkloadsHTTP{project: "example-project", base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) {
				t.Fatal("expanded read capability dispatched")
				return nil, nil
			})}
			if _, err := transport.RoundTrip(req); err == nil {
				t.Fatal("expanded capability accepted")
			}
		})
	}
}

func firewallWorkloadDeletionItem(t *testing.T) compensableNetworkResource {
	t.Helper()
	intent := networkIntent(bootstrap.IntentFirewall)
	target := networkTarget(t)
	c, _ := testNetworkClient(t)
	auth := networkAuthorization(intent, target.Preflight)
	plan, err := c.admit(auth, intent, networkStepResources(intent.Kind), target)
	if err != nil {
		t.Fatal(err)
	}
	records := createdRecords(auth, intent, intent.ResourceIDs...)
	for i := range records {
		proof, err := verifyNetworkInsertion([]byte(firewallInsertionFixture(records[i].ResourceID)), plan[i], networkCreationWire{ID: records[i].IncarnationID, Name: records[i].Name, CreationTimestamp: fixedClock()}, fixedClock(), fixedClock())
		if err != nil {
			t.Fatal(err)
		}
		records[i].CreationEvidence = proof
	}
	items, err := admitCompensation(plan, auth, intent, records)
	if err != nil {
		t.Fatal(err)
	}
	return items[0]
}

func TestGoogleFirewallWorkloadsCleanupDomain(t *testing.T) {
	for _, fault := range []string{"empty", "other network", "same network", "second nic", "duplicate id", "missing nic", "missing network", "denied", "late denied", "identity drift", "cancel", "malformed"} {
		t.Run(fault, func(t *testing.T) {
			item := firewallWorkloadDeletionItem(t)
			c, fake := testNetworkClient(t)
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", networkTestAccount), identityProjectFixture, 200)
			c.googleIdentity = r
			base, calls := r.base, 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "cloudresourcemanager.googleapis.com" && calls > 0 && fault == "identity drift" {
					return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200), nil
				}
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				if req.Method != "GET" {
					t.Fatal("mutation")
				}
				if strings.HasSuffix(req.URL.Path, "/global/operations") {
					return inheritedRoleHTTPResponse(req, `{"items":`+firewallInsertionFixture(item.expected.resource.ID)+`}`, 200), nil
				}
				if !strings.HasSuffix(req.URL.Path, "/aggregated/instances") {
					t.Fatal("read after workload failure")
				}
				calls++
				if req.URL.Query().Has("filter") || req.URL.Query().Has("returnPartialSuccess") {
					t.Fatal("incomplete workload inventory")
				}
				rows := `[{"id":"8001","networkInterfaces":[{"network":"https://www.googleapis.com/compute/v1/projects/example-project/global/networks/other-network"}]}]`
				status := 200
				switch fault {
				case "empty", "identity drift":
					rows = `[]`
				case "same network":
					rows = strings.ReplaceAll(rows, "other-network", item.expected.firewall.network)
				case "second nic":
					rows = `[{"id":"8001","networkInterfaces":[{"network":"https://www.googleapis.com/compute/v1/projects/example-project/global/networks/other-network"},{"network":"https://www.googleapis.com/compute/v1/projects/example-project/global/networks/` + item.expected.firewall.network + `"}]}]`
				case "duplicate id":
					rows = `[` + rows[1:len(rows)-1] + `,` + rows[1:len(rows)-1] + `]`
				case "missing nic":
					rows = `[{"id":"8001"}]`
				case "missing network":
					rows = `[{"id":"8001","networkInterfaces":[{}]}]`
				case "denied":
					status = 403
				case "late denied":
					if calls == 1 {
						return inheritedRoleHTTPResponse(req, `{"nextPageToken":"second"}`, 200), nil
					}
					status = 403
				case "cancel":
					cancel()
					return nil, ctx.Err()
				case "malformed":
					rows = `null`
				}
				return inheritedRoleHTTPResponse(req, `{"items":{"zones/us-central1-a":{"instances":`+rows+`}}}`, status), nil
			})
			approvals := 0
			var err error
			positive := fault == "empty" || fault == "other network"
			if positive {
				err = c.requireNoFirewallWorkloads(ctx, item.expected)
			} else {
				_, err = c.deleteRecordedNetwork(ctx, item, func() error { approvals++; return nil })
			}
			want := 1
			if fault == "late denied" {
				want = 2
			}
			if approvals != 0 || len(fake.calls) != 0 || calls != want {
				t.Fatal("unsafe approval/mutation/fallback", approvals, calls, len(fake.calls))
			}
			if positive {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			kind := NetworkFailureSchema
			switch fault {
			case "same network", "second nic":
				kind = NetworkFailureDrift
			case "denied", "late denied", "identity drift", "cancel":
				kind = NetworkFailureProcess
			}
			assertNetworkFailure(t, fault, err, kind, domain.MutationNotOccurred)
		})
	}
}
