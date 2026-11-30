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

func TestGoogleRouterObservationAdmission(t *testing.T) {
	for _, fault := range []string{"none", "denied", "malformed", "wrong name", "interface", "BGP", "foreign NAT", "duplicate NAT", "encrypted", "wrong network", "wrong region", "multiple", "identity drift", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			intent, target := networkIntent(bootstrap.IntentNAT), networkTarget(t)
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
				if req.Method != "GET" || !strings.HasSuffix(req.URL.Path, "/regions/us-central1/routers") || req.URL.Query().Get("filter") != `name eq ".*\bctrldb\-test\-router\b.*"` {
					t.Fatal("unsafe observation")
				}
				rows, status := presentRouter, 200
				switch fault {
				case "denied":
					rows = `[]`
					status = 403
				case "malformed":
					rows = `null`
				case "wrong name":
					rows = strings.ReplaceAll(rows, "ctrldb-test-router", "ctrldb-other-router")
				case "interface":
					rows = strings.Replace(rows, `"network"`, `"interfaces":[{"name":"peer"}],"network"`, 1)
				case "BGP":
					rows = strings.Replace(rows, `"network"`, `"bgpPeers":[{"name":"peer"}],"network"`, 1)
				case "foreign NAT":
					rows = strings.Replace(rows, `"network"`, `"nats":[{"name":"foreign"}],"network"`, 1)
				case "duplicate NAT":
					rows = strings.Replace(rows, `"network"`, `"nats":[{"name":"ctrldb-test-nat"},{"name":"ctrldb-test-nat"}],"network"`, 1)
				case "encrypted":
					rows = strings.Replace(rows, `"network"`, `"encryptedInterconnectRouter":true,"network"`, 1)
				case "wrong network":
					rows = strings.ReplaceAll(rows, "global/networks/ctrldb-test-vpc", "global/networks/other-network")
				case "wrong region":
					rows = strings.ReplaceAll(rows, "us-central1", "us-east1")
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
				if err != nil || got.IncarnationID != routerIncarnation || got.Outcome != NetworkResourceAlreadyPresent {
					t.Fatal("existing network changed", err)
				}
				return
			}
			kind := NetworkFailureDrift
			switch fault {
			case "denied", "identity drift", "cancel":
				kind = NetworkFailureProcess
			case "malformed", "wrong name", "wrong region", "multiple":
				kind = NetworkFailureSchema
			}
			assertNetworkFailure(t, fault, err, kind, domain.MutationNotOccurred)
		})
	}
}

func TestGoogleRouterObservationPostCreateCustody(t *testing.T) {
	for _, fault := range []string{"none", "denied", "absent", "replaced", "final identity"} {
		t.Run(fault, func(t *testing.T) {
			intent, target := networkIntent(bootstrap.IntentNAT), networkTarget(t)
			c, fake := testNetworkClient(t, ok(routerCreationFixture()))
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", networkTestAccount), identityProjectFixture, 200)
			c.googleIdentity = r
			base, reads := r.base, 0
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
				case strings.HasSuffix(req.URL.Path, "/routers"):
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
					rows := presentRouter
					if fault == "absent" {
						rows = "[]"
					}
					if fault == "replaced" {
						rows = strings.ReplaceAll(rows, `"id":"`+routerIncarnation+`"`, `"id":"9999"`)
					}
					return inheritedRoleHTTPResponse(req, `{"items":`+rows+`}`, 200), nil
				case strings.HasSuffix(req.URL.Path, "/operations"):
					rows := "[]"
					if strings.HasPrefix(req.URL.Query().Get("filter"), "(targetId eq ") {
						rows = routerInsertionFixture()
					}
					return inheritedRoleHTTPResponse(req, `{"items":`+rows+`}`, 200), nil
				default:
					t.Fatal("unexpected capability")
					return nil, nil
				}
			})
			resources, err := expectedNetworkResources(intent, networkStepResources(intent.Kind), target)
			if err != nil {
				t.Fatal(err)
			}
			approvals := 0
			result, err := c.applyResource(context.Background(), resources[0], true, func() error { approvals++; return nil })
			if fault == "none" {
				if err != nil {
					t.Fatal("valid subnet creation failed", err)
				}
			} else {
				assertNetworkFailure(t, fault, err, NetworkFailureUnverified, domain.MutationOccurred)
			}
			if reads != 2 || countCreates(fake.calls) != 1 || len(fake.calls) != 1 || approvals != 2 || result.IncarnationID != routerIncarnation || result.CreationEvidence == nil || result.Outcome != NetworkResourceCreated {
				t.Fatal("creation custody lost or mutation repeated")
			}
		})
	}
}

func TestGoogleRouterObservationApprovalStopsMutation(t *testing.T) {
	for _, rejectAt := range []int{1, 2} {
		t.Run(string(rune('0'+rejectAt)), func(t *testing.T) {
			intent, target := networkIntent(bootstrap.IntentNAT), networkTarget(t)
			resources, err := expectedNetworkResources(intent, networkStepResources(intent.Kind), target)
			if err != nil {
				t.Fatal(err)
			}
			c, fake := testNetworkClient(t)
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", networkTestAccount), identityProjectFixture, 200)
			c.googleIdentity = r
			base := r.base
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				if req.Method != "GET" || (!strings.HasSuffix(req.URL.Path, "/routers") && !strings.HasSuffix(req.URL.Path, "/operations")) {
					t.Fatal("unexpected capability")
				}
				return inheritedRoleHTTPResponse(req, `{"items":[]}`, 200), nil
			})
			sentinel := errors.New("approval rejected")
			approvals := 0
			_, err = c.applyResource(context.Background(), resources[0], true, func() error {
				approvals++
				if approvals == rejectAt {
					return sentinel
				}
				return nil
			})
			if !errors.Is(err, sentinel) || approvals != rejectAt || len(fake.calls) != 0 {
				t.Fatal("failed approval dispatched mutation", err, approvals, len(fake.calls))
			}
		})
	}
}

func TestGoogleRouterObservationParentContinuity(t *testing.T) {
	intent, target := networkIntent(bootstrap.IntentNAT), networkTarget(t)
	c, fake := testNetworkClient(t)
	r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", networkTestAccount), identityProjectFixture, 200)
	c.googleIdentity = r
	base := r.base
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" {
			return base.RoundTrip(req)
		}
		if req.Method == "GET" && strings.HasSuffix(req.URL.Path, "/getRouterStatus") {
			return inheritedRoleHTTPResponse(req, presentStatus, 200), nil
		}
		if req.Method == "GET" && strings.HasSuffix(req.URL.Path, "/routers/ctrldb-test-router") {
			return inheritedRoleHTTPResponse(req, `{"nats":`+presentNAT+`}`, 200), nil
		}
		if req.Method != "GET" || !strings.HasSuffix(req.URL.Path, "/routers") {
			t.Fatal("unexpected native dispatch")
		}
		if req.URL.Query().Get("filter") == "id eq "+routerIncarnation {
			return inheritedRoleHTTPResponse(req, `{"items":`+presentNATOwner+`}`, 200), nil
		}
		return inheritedRoleHTTPResponse(req, `{"items":`+presentRouter+`}`, 200), nil
	})
	result, err := c.VerifyStep(context.Background(), networkAuthorization(intent, target.Preflight), intent, networkStepResources(intent.Kind), target)
	if err != nil || len(result.Resources) != 2 || result.Resources[0].IncarnationID != routerIncarnation || result.Resources[1].ParentIncarnationID != routerIncarnation || countCreates(fake.calls) != 0 {
		t.Fatal("original router identity not propagated", err)
	}
}
