// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"net/http"
	"strings"
	"testing"
)

func TestGoogleCleanupPendingFreshPages(t *testing.T) {
	for _, kind := range []bootstrap.ResourceKind{bootstrap.ResourceNetwork, bootstrap.ResourceFirewall} {
		for _, rows := range []string{`[]`, `[{}]`, `[{"id":"0"}]`, `[{"id":"18446744073709551615","status":"DONE"}]`} {
			t.Run(string(kind)+rows, func(t *testing.T) {
				item := deletionItem(t)
				expected := item.expected
				expected.resource.Kind = kind
				if kind == bootstrap.ResourceFirewall {
					expected.resource.ProviderID = strings.Replace(expected.resource.ProviderID, "/networks/", "/firewalls/", 1)
				}
				c, fake := testNetworkClient(t)
				r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", networkTestAccount), identityProjectFixture, 200)
				c.googleIdentity = r
				base, calls := r.base, 0
				r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.URL.Host != "compute.googleapis.com" {
						return base.RoundTrip(req)
					}
					calls++
					if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/global/operations" || req.URL.Query().Get("filter") != googleTargetPendingFilter(expected.resource.ProviderID) || req.URL.Query().Get("fields") != googleTargetPendingOperationsProjection {
						t.Fatal("unsafe pending request")
					}
					if calls%2 == 1 {
						if req.URL.Query().Has("pageToken") {
							t.Fatal("reused cursor")
						}
						return inheritedRoleHTTPResponse(req, `{"nextPageToken":"second"}`, 200), nil
					}
					if req.URL.Query().Get("pageToken") != "second" {
						t.Fatal("pagination")
					}
					return inheritedRoleHTTPResponse(req, `{"items":`+rows+`}`, 200), nil
				})
				for i := 0; i < 2; i++ {
					raw, err := c.readCleanupPendingOperations(context.Background(), expected, "cleanup dependencies")
					if err != nil || emptyNetworkInventory(raw) != (rows == `[]`) {
						t.Fatal("changed emptiness decision", err)
					}
				}
				if calls != 4 || len(fake.calls) != 0 {
					t.Fatal("cached observation or legacy fallback", calls)
				}
			})
		}
	}
}

func TestGoogleCleanupPendingRejectsBeforeApproval(t *testing.T) {
	for _, fault := range []string{"present", "missing id", "denied", "malformed", "identity drift", "cancel", "done row", "late denied"} {
		t.Run(fault, func(t *testing.T) {
			item := deletionItem(t)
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
					t.Fatal("mutation dispatched")
				}
				switch {
				case strings.HasSuffix(req.URL.Path, "/global/operations") && req.URL.Query().Get("filter") == "id eq "+item.record.CreationEvidence.OperationID:
					return inheritedRoleHTTPResponse(req, `{"items":`+networkInsertionFixture()+`}`, 200), nil
				case strings.HasSuffix(req.URL.Path, "/global/routes"):
					return inheritedRoleHTTPResponse(req, `{"items":`+strings.ReplaceAll(networkRoutesFixture(), `"tags":null`, `"tags":[]`)+`}`, 200), nil
				case strings.HasSuffix(req.URL.Path, "/aggregated/subnetworks"):
					return inheritedRoleHTTPResponse(req, `{}`, 200), nil
				case strings.HasSuffix(req.URL.Path, "/aggregated/routers"):
					return inheritedRoleHTTPResponse(req, `{}`, 200), nil
				case strings.HasSuffix(req.URL.Path, "/global/firewalls"):
					return inheritedRoleHTTPResponse(req, `{}`, 200), nil
				case strings.HasSuffix(req.URL.Path, "/global/operations"):
					calls++
					if req.URL.Query().Get("filter") != googleTargetPendingFilter(item.expected.resource.ProviderID) || req.URL.Query().Get("fields") != googleTargetPendingOperationsProjection {
						t.Fatal("incorrect pending capability")
					}
					body, status := `{"items":[{"id":"42","status":"RUNNING"}]}`, 200
					switch fault {
					case "missing id":
						body = `{"items":[{}]}`
					case "done row":
						body = `{"items":[{"id":"42","status":"DONE"}]}`
					case "late denied":
						if calls == 1 {
							body = `{"nextPageToken":"second"}`
						} else {
							status = 403
						}
					case "denied":
						status = 403
					case "malformed":
						body = `{"items":null}`
					case "identity drift":
						body = `{}`
					case "cancel":
						cancel()
						return nil, ctx.Err()
					}
					return inheritedRoleHTTPResponse(req, body, status), nil
				default:
					t.Fatal("read after blocking dependency")
					return nil, nil
				}
			})
			approvals := 0
			_, err := c.deleteRecordedNetwork(ctx, item, func() error { approvals++; return nil })
			want := 1
			if fault == "late denied" {
				want = 2
			}
			failure := NetworkFailureDrift
			switch fault {
			case "denied", "late denied", "identity drift", "cancel":
				failure = NetworkFailureProcess
			}
			assertNetworkFailure(t, fault, err, failure, domain.MutationNotOccurred)
			if err == nil || calls != want || approvals != 0 || len(fake.calls) != 0 {
				t.Fatal("dependency failure reached approval or mutation", err, calls, approvals, len(fake.calls))
			}
		})
	}
}
