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

func TestGoogleNetworkObservationAdmission(t *testing.T) {
	for _, fault := range []string{"none", "denied", "malformed", "wrong name", "missing bool", "auto network", "peering", "wrong owner", "multiple", "identity drift", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			intent, target := networkIntent(bootstrap.IntentNetwork), networkTarget(t)
			resources, err := expectedNetworkResources(intent, networkStepResources(intent.Kind), target)
			if err != nil {
				t.Fatal(err)
			}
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
				calls++
				if req.Method != "GET" || !strings.HasSuffix(req.URL.Path, "/global/networks") || req.URL.Query().Get("filter") != `name eq ".*\bctrldb\-test\-vpc\b.*"` {
					t.Fatal("unsafe observation")
				}
				rows, status := presentNetwork, 200
				switch fault {
				case "denied":
					rows = `[]`
					status = 403
				case "malformed":
					rows = `null`
				case "wrong name":
					rows = strings.ReplaceAll(rows, "ctrldb-test-vpc", "ctrldb-other-vpc")
				case "missing bool":
					rows = strings.ReplaceAll(rows, `,"autoCreateSubnetworks":false`, "")
				case "auto network":
					rows = strings.ReplaceAll(rows, `"autoCreateSubnetworks":false`, `"autoCreateSubnetworks":true`)
				case "peering":
					rows = strings.ReplaceAll(rows, `"autoCreateSubnetworks":false`, `"autoCreateSubnetworks":false,"peerings":[{"name":"other"}]`)
				case "wrong owner":
					rows = strings.ReplaceAll(rows, "ctrldb-ownership/", "other-ownership/")
				case "multiple":
					rows = strings.TrimSuffix(rows, "]") + "," + strings.TrimPrefix(rows, "[")
				case "cancel":
					cancel()
					return nil, req.Context().Err()
				}
				return inheritedRoleHTTPResponse(req, `{"items":`+rows+`}`, status), nil
			})
			approvals := 0
			got, err := c.applyResource(ctx, resources[0], true, func() error { approvals++; return nil })
			if approvals != 0 || len(fake.calls) != 0 || calls != 1 {
				t.Fatal("observation failure mutated, retried or fell back", approvals, len(fake.calls), calls)
			}
			if fault == "none" {
				if err != nil || got.IncarnationID != networkIncarnation || got.Outcome != NetworkResourceAlreadyPresent {
					t.Fatal("existing network changed", err)
				}
				return
			}
			kind := NetworkFailureDrift
			switch fault {
			case "denied", "identity drift", "cancel":
				kind = NetworkFailureProcess
			case "malformed", "wrong name", "multiple":
				kind = NetworkFailureSchema
			}
			assertNetworkFailure(t, fault, err, kind, domain.MutationNotOccurred)
		})
	}
}

func TestGoogleNetworkObservationPostCreateCustody(t *testing.T) {
	for _, fault := range []string{"denied", "absent", "replaced", "final identity"} {
		t.Run(fault, func(t *testing.T) {
			intent, target := networkIntent(bootstrap.IntentNetwork), networkTarget(t)
			c, fake := testNetworkClient(t, ok(networkCreationFixture()))
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", networkTestAccount), identityProjectFixture, 200)
			c.googleIdentity = r
			base, reads, routes := r.base, 0, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "cloudresourcemanager.googleapis.com" && reads == 2 && fault == "final identity" {
					return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200), nil
				}
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				if res, ok := simulateNativeNetworkWrite(t, req, fake); ok {
					return res, nil
				}
				switch {
				case strings.HasSuffix(req.URL.Path, "/networks"):
					reads++
					if reads == 1 {
						return inheritedRoleHTTPResponse(req, `{"items":[]}`, 200), nil
					}
					if reads != 2 {
						t.Fatal("observation retried")
					}
					if fault == "denied" {
						return inheritedRoleHTTPResponse(req, `{}`, 403), nil
					}
					rows := presentNetwork
					if fault == "absent" {
						rows = "[]"
					}
					if fault == "replaced" {
						rows = strings.ReplaceAll(rows, `"id":"1001"`, `"id":"9999"`)
					}
					return inheritedRoleHTTPResponse(req, `{"items":`+rows+`}`, 200), nil
				case strings.HasSuffix(req.URL.Path, "/routes"):
					routes++
					rows := "[]"
					if routes == 2 {
						rows = networkRoutesFixture()
					}
					return inheritedRoleHTTPResponse(req, `{"items":`+rows+`}`, 200), nil
				case strings.HasSuffix(req.URL.Path, "/operations"):
					rows := "[]"
					if strings.HasPrefix(req.URL.Query().Get("filter"), "(targetId eq ") {
						rows = networkInsertionFixture()
					}
					return inheritedRoleHTTPResponse(req, `{"items":`+rows+`}`, 200), nil
				default:
					t.Fatal("unexpected capability")
					return nil, nil
				}
			})
			result, err := c.ApplyStep(context.Background(), networkAuthorization(intent, target.Preflight), intent, networkStepResources(intent.Kind), target)
			assertNetworkFailure(t, fault, err, NetworkFailureUnverified, domain.MutationOccurred)
			if reads != 2 || countCreates(fake.calls) != 1 || len(fake.calls) != 1 || len(result.Created) != 1 || result.Created[0].IncarnationID != networkIncarnation || result.Created[0].CreationEvidence == nil || len(result.Created[0].CreationEvidence.Routes) != 1 {
				t.Fatal("creation custody lost or mutation repeated")
			}
		})
	}
}
