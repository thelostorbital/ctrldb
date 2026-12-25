// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"errors"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"net/http"
	"strings"
	"testing"
)

func TestGoogleTargetPendingClientAdmission(t *testing.T) {
	for _, kind := range []bootstrap.IntentKind{bootstrap.IntentNetwork, bootstrap.IntentSubnet, bootstrap.IntentNAT, bootstrap.IntentFirewall} {
		for _, fault := range []string{"occupied", "done returned", "empty item", "denied", "malformed", "late denied", "final identity", "canceled", "approval"} {
			t.Run(string(kind)+"/"+fault, func(t *testing.T) {
				intent, target := networkIntent(kind), networkTarget(t)
				resources, err := expectedNetworkResources(intent, networkStepResources(kind), target)
				if err != nil || len(resources) == 0 {
					t.Fatal("fixture", err)
				}
				expected := resources[0]
				c, fake := testNetworkClient(t)
				r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", networkTestAccount), identityProjectFixture, 200)
				c.googleIdentity = r
				base, calls := r.base, 0
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if fault == "canceled" {
					cancel()
				}
				r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.URL.Host == "cloudresourcemanager.googleapis.com" && calls > 0 && fault == "final identity" {
						return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200), nil
					}
					if req.URL.Host != "compute.googleapis.com" {
						return base.RoundTrip(req)
					}
					// Preserve each resource's route prerequisite before immediate approval.
					if !strings.HasSuffix(req.URL.Path, "/operations") {
						if kind == bootstrap.IntentSubnet {
							return inheritedRoleHTTPResponse(req, `{"items":`+networkRoutesFixture()+`}`, 200), nil
						}
						return inheritedRoleHTTPResponse(req, `{"items":[]}`, 200), nil
					}
					calls++
					if req.Method != "GET" || req.URL.Query().Get("filter") != googleTargetPendingFilter(expected.resource.ProviderID) {
						t.Fatal("unsafe target")
					}
					switch fault {
					case "occupied":
						return inheritedRoleHTTPResponse(req, `{"items":[{"id":"7001","status":"RUNNING"}]}`, 200), nil
					case "done returned":
						return inheritedRoleHTTPResponse(req, `{"items":[{"id":"7001","status":"DONE"}]}`, 200), nil
					case "empty item":
						return inheritedRoleHTTPResponse(req, `{"items":[{}]}`, 200), nil
					case "denied":
						return inheritedRoleHTTPResponse(req, `{"error":{"message":"SYNTHETIC_SECRET"}}`, 403), nil
					case "malformed":
						return inheritedRoleHTTPResponse(req, `{"items":null}`, 200), nil
					case "late denied":
						if calls == 1 {
							return inheritedRoleHTTPResponse(req, `{"nextPageToken":"second"}`, 200), nil
						}
						return inheritedRoleHTTPResponse(req, `{}`, 403), nil
					default:
						return inheritedRoleHTTPResponse(req, `{"items":[]}`, 200), nil
					}
				})
				approvalErr := errors.New("approval denied")
				approvals := 0
				proof, err := c.createNetworkResource(ctx, expected, func() error { approvals++; return approvalErr })
				if err == nil || proof != nil || len(fake.calls) != 0 {
					t.Fatal("failed admission mutated or fell back", err)
				}
				if fault == "approval" {
					if !errors.Is(err, approvalErr) || approvals != 1 {
						t.Fatal("immediate approval not enforced", err)
					}
				} else {
					if approvals != 0 {
						t.Fatal("approval reached after failed preflight")
					}
					want := NetworkFailureUnverified
					if fault == "denied" || fault == "late denied" || fault == "final identity" || fault == "canceled" {
						want = NetworkFailureProcess
					}
					assertNetworkFailure(t, fault, err, want, domain.MutationNotOccurred)
				}
				wantCalls := 1
				if fault == "late denied" {
					wantCalls = 2
				}
				if fault == "canceled" {
					wantCalls = 0
				}
				if calls != wantCalls {
					t.Fatal("retry or lost preflight", calls)
				}
			})
		}
	}
}
