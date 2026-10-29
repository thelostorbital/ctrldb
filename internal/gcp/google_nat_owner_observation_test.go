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

func TestGoogleNATOwnerObservation(t *testing.T) {
	for _, fault := range []string{"none", "denied", "empty", "malformed", "replaced", "name", "region", "network", "NAT disappeared", "NAT changed", "duplicate", "identity drift", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			intent, target := networkIntent(bootstrap.IntentNAT), networkTarget(t)
			resources, err := expectedNetworkResources(intent, networkStepResources(intent.Kind), target)
			if err != nil {
				t.Fatal(err)
			}
			expected := resources[1]
			expected.parentIncarnationID = routerIncarnation
			c, fake := testNetworkClient(t)
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", networkTestAccount), identityProjectFixture, 200)
			c.googleIdentity = r
			base, owners, statuses := r.base, 0, 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "cloudresourcemanager.googleapis.com" && owners > 0 && fault == "identity drift" {
					return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200), nil
				}
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				if req.Method == "GET" && strings.HasSuffix(req.URL.Path, "/getRouterStatus") {
					statuses++
					return inheritedRoleHTTPResponse(req, presentStatus, 200), nil
				}
				if req.Method != "GET" {
					t.Fatal("mutation capability")
				}
				if strings.HasSuffix(req.URL.Path, "/routers/ctrldb-test-router") {
					return inheritedRoleHTTPResponse(req, `{"nats":`+presentNAT+`}`, 200), nil
				}
				owners++
				if !strings.HasSuffix(req.URL.Path, "/regions/us-central1/routers") || req.URL.Query().Get("filter") != "id eq "+routerIncarnation || req.URL.Query().Get("fields") != googleNATOwnersProjection {
					t.Fatal("unsafe owner request")
				}
				rows, status := presentNATOwner, 200
				switch fault {
				case "denied":
					status = 403
				case "empty":
					rows = `[]`
				case "malformed":
					rows = `null`
				case "replaced":
					rows = strings.ReplaceAll(rows, `"id":"`+routerIncarnation+`"`, `"id":"9999"`)
				case "name":
					rows = strings.ReplaceAll(rows, "ctrldb-test-router", "other-router")
				case "region":
					rows = strings.ReplaceAll(rows, "us-central1", "us-east1")
				case "network":
					rows = strings.ReplaceAll(rows, "networks/ctrldb-test-vpc", "networks/other-vpc")
				case "NAT disappeared":
					rows = strings.ReplaceAll(rows, presentNAT, `[]`)
				case "NAT changed":
					rows = strings.ReplaceAll(rows, "AUTO_ONLY", "MANUAL_ONLY")
				case "duplicate":
					rows = strings.TrimSuffix(rows, "]") + "," + strings.TrimPrefix(rows, "[")
				case "cancel":
					cancel()
					return nil, ctx.Err()
				}
				return inheritedRoleHTTPResponse(req, `{"items":`+rows+`}`, status), nil
			})
			approvals := 0
			got, err := c.applyResource(ctx, expected, true, func() error { approvals++; return nil })
			if approvals != 0 || countCreates(fake.calls) != 0 || owners != 1 {
				t.Fatal("owner failure mutated or retried")
			}
			if fault == "none" {
				if err != nil || got.ParentIncarnationID != routerIncarnation || len(fake.calls) != 0 || statuses != 1 {
					t.Fatal("owner continuity lost", err)
				}
				return
			}
			kind := NetworkFailureSchema
			switch fault {
			case "denied", "identity drift", "cancel":
				kind = NetworkFailureProcess
			case "NAT disappeared", "NAT changed":
				kind = NetworkFailureDrift
			}
			assertNetworkFailure(t, fault, err, kind, domain.MutationNotOccurred)
			if len(fake.calls) != 0 || statuses != 0 {
				t.Fatal("invalid owner reached status")
			}
		})
	}
}
