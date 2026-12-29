// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"net/http"
	"strings"
	"testing"
)

func TestGoogleNetworkDeletionOperation(t *testing.T) {
	for _, fault := range []string{"none", "paged", "denied", "quota", "missing", "malformed", "duplicate", "wrong target", "running", "warning", "late denied", "cycle", "identity drift", "cancel", "approval", "inventory present", "route present", "inventory denied", "route denied", "inventory drift", "route drift", "inventory cancel", "route cancel"} {
		t.Run(fault, func(t *testing.T) {
			item := deletionItem(t)
			c, fake := testNetworkClient(t, ok(""))
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", networkTestAccount), identityProjectFixture, 200)
			c.googleIdentity = r
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			base, calls, inventories, deletes, approvals := r.base, 0, 0, 0, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "cloudresourcemanager.googleapis.com" && ((calls > 0 && fault == "identity drift") || (inventories > 0 && fault == "inventory drift") || (inventories > 1 && fault == "route drift")) {
					return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200), nil
				}
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				// The selected client deletes through the official client and
				// waits for the operation, as the pinned command did.
				if req.Method == "DELETE" {
					deletes++
					if deletes != 1 || req.URL.Path != "/compute/v1/projects/example-project/global/networks/1001" || req.URL.RawQuery != "" || approvals != 1 {
						t.Fatal("unexpected native mutation")
					}
					return inheritedRoleHTTPResponse(req, `{"name":"operation-delete-1001","targetId":"1001","status":"RUNNING"}`, 200), nil
				}
				if req.Method != "GET" {
					t.Fatal("unexpected native mutation")
				}
				if req.URL.Path == "/compute/v1/projects/example-project/global/operations/operation-delete-1001" {
					return inheritedRoleHTTPResponse(req, `{"name":"operation-delete-1001","targetId":"1001","status":"DONE"}`, 200), nil
				}
				if req.URL.Query().Get("fields") == googleNetworkFirewallDependenciesProjection && (req.URL.Query().Get("filter") == "id eq "+item.record.IncarnationID || req.URL.Query().Get("filter") == "id eq "+item.record.CreationEvidence.Routes[0].IncarnationID) {
					inventories++
					if deletes != 1 || calls == 0 {
						t.Fatal("inventory before verified deletion")
					}
					collection, id := "networks", item.record.IncarnationID
					if inventories == 2 {
						collection, id = "routes", item.record.CreationEvidence.Routes[0].IncarnationID
					}
					if req.URL.Path != "/compute/v1/projects/example-project/global/"+collection || req.URL.Query().Get("filter") != "id eq "+id {
						t.Fatal("inventory order or selector changed")
					}
					body, status := `{}`, 200
					relevant := (inventories == 1 && strings.HasPrefix(fault, "inventory ")) || (inventories == 2 && strings.HasPrefix(fault, "route "))
					if relevant {
						switch {
						case strings.HasSuffix(fault, "present"):
							body = `{"items":[{"id":"42"}]}`
						case strings.HasSuffix(fault, "denied"):
							status = 403
						case strings.HasSuffix(fault, "cancel"):
							cancel()
							return nil, ctx.Err()
						}
					}
					return inheritedRoleHTTPResponse(req, body, status), nil
				}

				switch {
				case strings.HasSuffix(req.URL.Path, "/global/operations") && req.URL.Query().Get("filter") == "id eq "+item.record.CreationEvidence.OperationID:
					return inheritedRoleHTTPResponse(req, `{"items":`+networkInsertionFixture()+`}`, 200), nil
				case strings.HasSuffix(req.URL.Path, "/global/routes"):
					return inheritedRoleHTTPResponse(req, `{"items":`+strings.ReplaceAll(networkRoutesFixture(), `"tags":null`, `"tags":[]`)+`}`, 200), nil
				case strings.HasSuffix(req.URL.Path, "/aggregated/subnetworks"), strings.HasSuffix(req.URL.Path, "/aggregated/routers"), strings.HasSuffix(req.URL.Path, "/global/firewalls"):
					return inheritedRoleHTTPResponse(req, `{}`, 200), nil
				case strings.HasSuffix(req.URL.Path, "/global/networks"):
					return inheritedRoleHTTPResponse(req, `{"items":`+presentNetwork+`}`, 200), nil
				case strings.HasSuffix(req.URL.Path, "/global/operations") && req.URL.Query().Get("filter") == googleTargetPendingFilter(item.expected.resource.ProviderID):
					return inheritedRoleHTTPResponse(req, `{}`, 200), nil
				}
				calls++
				if req.URL.Path != "/compute/v1/projects/example-project/global/operations" || req.URL.Query().Get("filter") != `(targetId eq 1001)(operationType eq ".*\bdelete\b.*")` || req.URL.Query().Get("fields") != googleInsertionOperationsProjection {
					t.Fatal("unsafe deletion read")
				}
				if deletes != 1 {
					t.Fatal("read before exact single deletion")
				}
				rows, status := networkDeletionFixture(), 200
				switch fault {
				case "denied":
					status = 403
				case "quota":
					status = 429
				case "missing":
					rows = `[]`
				case "malformed":
					rows = `null`
				case "wrong target":
					rows = strings.ReplaceAll(rows, `"targetId":"1001"`, `"targetId":"9999"`)
				case "running":
					rows = strings.ReplaceAll(rows, `"status":"DONE"`, `"status":"RUNNING"`)
				case "duplicate":
					rows = strings.TrimSuffix(rows, "]") + "," + strings.TrimPrefix(rows, "[")
				case "cancel":
					cancel()
					return nil, ctx.Err()
				}
				body := `{"items":` + rows + `}`
				switch fault {
				case "warning":
					body = `{"warning":{"code":"UNKNOWN"}}`
				case "cycle":
					body = `{"nextPageToken":"same"}`
				case "paged", "late denied":
					if calls == 1 {
						body = `{"nextPageToken":"second"}`
					} else {
						if req.URL.Query().Get("pageToken") != "second" {
							t.Fatal("pagination")
						}
						if fault == "late denied" {
							status = 403
						}
					}
				}
				return inheritedRoleHTTPResponse(req, body, status), nil
			})
			receipt, err := c.deleteRecordedNetwork(ctx, item, func() error {
				approvals++
				if fault == "approval" {
					return networkError(NetworkFailureAuthorization, "expired approval")
				}
				return nil
			})
			positive := fault == "none" || fault == "paged"
			want, wantLegacy := 1, 1
			if fault == "paged" || fault == "late denied" || fault == "cycle" {
				want = 2
			}
			if positive {
				wantLegacy = 1
				if err != nil || receipt == nil || receipt.IncarnationID != networkIncarnation {
					t.Fatal("lost verified deletion", err)
				}
			} else if fault == "approval" {
				want = 0
				wantLegacy = 0
				assertNetworkFailure(t, fault, err, NetworkFailureAuthorization, domain.MutationNotOccurred)
			} else if strings.HasPrefix(fault, "inventory ") || strings.HasPrefix(fault, "route ") {
				assertNetworkFailure(t, fault, err, NetworkFailureUnverified, domain.MutationOccurred)
				if receipt == nil {
					t.Fatal("verified deletion receipt lost")
				}
			} else {
				assertNetworkFailure(t, fault, err, NetworkFailureUnverified, domain.MutationUnknown)
			}
			wantInventories := 0
			if positive || strings.HasPrefix(fault, "route ") {
				wantInventories = 2
			} else if strings.HasPrefix(fault, "inventory ") {
				wantInventories = 1
			}
			if calls != want || deletes != wantLegacy || len(fake.calls) != 0 || approvals != 1 || inventories != wantInventories {
				t.Fatal("retry or fallback", calls, deletes, len(fake.calls), approvals)
			}
		})
	}
}

func TestGoogleDeletionOperationSelection(t *testing.T) {
	for _, fault := range []string{"max id", "invalid", "mixed insertion", "mixed pending", "mixed operation", "regional"} {
		t.Run(fault, func(t *testing.T) {
			r, counts := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			selection := googleOperationSelection{deletionID: "18446744073709551615"}
			scope := googleOperationScope{kind: "global"}
			switch fault {
			case "invalid":
				selection.deletionID = "18446744073709551616"
			case "mixed insertion":
				selection.insertionID = "1001"
			case "mixed pending":
				selection.pendingID = "1001"
			case "mixed operation":
				selection.operationID = "1001"
			case "regional":
				scope = googleOperationScope{kind: "regions", location: "us-central1"}
			}
			base, calls := r.base, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if req.URL.Query().Get("filter") != `(targetId eq 18446744073709551615)(operationType eq ".*\bdelete\b.*")` {
					t.Fatal("numeric precision")
				}
				return inheritedRoleHTTPResponse(req, `{}`, 200), nil
			})
			raw, err := r.selectedOperationInventory(context.Background(), googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"}, scope, "projects/example-project/global/networks/example-network", selection)
			if fault == "max id" {
				if err != nil || !emptyNetworkInventory(raw) || calls != 1 {
					t.Fatal(err)
				}
				return
			}
			if err == nil || calls != 0 || counts[1] != 0 || counts[2] != 0 {
				t.Fatal("invalid selection dispatched")
			}
		})
	}
}
