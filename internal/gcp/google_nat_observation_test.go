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

func TestGoogleNATObservationAdmission(t *testing.T) {
	for _, fault := range []string{"none", "denied", "malformed", "manual", "private", "addresses", "ranges", "foreign", "duplicate", "absent", "identity drift", "owner replaced", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			intent, target := networkIntent(bootstrap.IntentNAT), networkTarget(t)
			resources, err := expectedNetworkResources(intent, networkStepResources(intent.Kind), target)
			if err != nil {
				t.Fatal(err)
			}
			expected := resources[1]
			expected.parentIncarnationID = routerIncarnation
			owner := presentNATOwner
			if fault == "owner replaced" {
				owner = strings.ReplaceAll(owner, `"id":"`+routerIncarnation+`"`, `"id":"9999"`)
			}
			c, fake := testNetworkClient(t)
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", networkTestAccount), identityProjectFixture, 200)
			c.googleIdentity = r
			base, calls, statuses := r.base, 0, 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "cloudresourcemanager.googleapis.com" && calls > 0 && fault == "identity drift" {
					return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200), nil
				}
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				if req.Method == "GET" && strings.HasSuffix(req.URL.Path, "/getRouterStatus") {
					statuses++
					return inheritedRoleHTTPResponse(req, presentStatus, 200), nil
				}
				if req.Method == "GET" && strings.HasSuffix(req.URL.Path, "/routers") {
					if req.URL.Query().Get("filter") != "id eq "+routerIncarnation {
						t.Fatal("lost numeric owner identity")
					}
					return inheritedRoleHTTPResponse(req, `{"items":`+owner+`}`, 200), nil
				}
				calls++
				if req.Method != "GET" || !strings.HasSuffix(req.URL.Path, "/routers/ctrldb-test-router") {
					t.Fatal("unsafe NAT observation")
				}
				rows, status := presentNAT, 200
				switch fault {
				case "denied":
					status = 403
				case "malformed":
					rows = `null`
				case "manual":
					rows = strings.ReplaceAll(rows, "AUTO_ONLY", "MANUAL_ONLY")
				case "private":
					rows = strings.ReplaceAll(rows, "PUBLIC", "PRIVATE")
				case "addresses":
					rows = strings.Replace(rows, `"type"`, `"natIps":["203.0.113.11"],"type"`, 1)
				case "ranges":
					rows = strings.ReplaceAll(rows, "ALL_SUBNETWORKS_ALL_IP_RANGES", "LIST_OF_SUBNETWORKS")
				case "foreign":
					rows = strings.ReplaceAll(rows, "ctrldb-test-nat", "other-nat")
				case "duplicate":
					rows = strings.TrimSuffix(rows, "]") + "," + strings.TrimPrefix(rows, "[")
				case "absent":
					rows = `[]`
				case "cancel":
					cancel()
					return nil, ctx.Err()
				}
				return inheritedRoleHTTPResponse(req, `{"nats":`+rows+`}`, status), nil
			})
			approvals := 0
			got, err := c.applyResource(ctx, expected, false, func() error { approvals++; return nil })
			if approvals != 0 || countCreates(fake.calls) != 0 || calls != 1 {
				t.Fatal("read mutated or retried")
			}
			if fault == "none" {
				if err != nil || got.ParentIncarnationID != routerIncarnation || got.Outcome != NetworkResourceAlreadyPresent || len(fake.calls) != 0 || statuses != 1 {
					t.Fatal("owner continuity lost", err)
				}
				return
			}
			kind := NetworkFailureDrift
			switch fault {
			case "denied", "identity drift", "cancel":
				kind = NetworkFailureProcess
			case "malformed", "duplicate", "owner replaced":
				kind = NetworkFailureSchema
			}
			assertNetworkFailure(t, fault, err, kind, domain.MutationNotOccurred)
			if len(fake.calls) != 0 || statuses != 0 {
				t.Fatal("failure crossed observation boundary")
			}
		})
	}
}
