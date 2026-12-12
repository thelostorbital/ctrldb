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

func TestGoogleNATStatusObservation(t *testing.T) {
	for _, fault := range []string{"none", "denied", "malformed", "network", "NAT name", "missing shortage", "shortage", "negative", "duplicate", "identity drift", "cancel"} {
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
			base, statusCalls := r.base, 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "cloudresourcemanager.googleapis.com" && statusCalls > 0 && fault == "identity drift" {
					return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200), nil
				}
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				if req.Method != "GET" {
					t.Fatal("mutation capability")
				}
				if strings.HasSuffix(req.URL.Path, "/routers/"+routerIncarnation) {
					return inheritedRoleHTTPResponse(req, `{"nats":`+presentNAT+`}`, 200), nil
				}
				if strings.HasSuffix(req.URL.Path, "/routers") {
					return inheritedRoleHTTPResponse(req, `{"items":`+presentNATOwner+`}`, 200), nil
				}
				statusCalls++
				if !strings.HasSuffix(req.URL.Path, "/routers/"+routerIncarnation+"/getRouterStatus") || req.URL.Query().Get("fields") != googleNATStatusFields {
					t.Fatal("unsafe status request")
				}
				body, status := presentStatus, 200
				switch fault {
				case "denied":
					status = 403
				case "malformed":
					body = `null`
				case "network":
					body = strings.ReplaceAll(body, "networks/ctrldb-test-vpc", "networks/other-vpc")
				case "NAT name":
					body = strings.ReplaceAll(body, "ctrldb-test-nat", "other-nat")
				case "missing shortage":
					body = strings.ReplaceAll(body, `,"minExtraNatIpsNeeded":0`, ``)
				case "shortage":
					body = strings.ReplaceAll(body, `"minExtraNatIpsNeeded":0`, `"minExtraNatIpsNeeded":1`)
				case "negative":
					body = strings.ReplaceAll(body, `"minExtraNatIpsNeeded":0`, `"minExtraNatIpsNeeded":-1`)
				case "duplicate":
					body = strings.ReplaceAll(body, `"natStatus":[`, `"natStatus":[{"name":"ctrldb-test-nat","minExtraNatIpsNeeded":0},`)
				case "cancel":
					cancel()
					return nil, ctx.Err()
				}
				return inheritedRoleHTTPResponse(req, body, status), nil
			})
			approvals := 0
			got, err := c.applyResource(ctx, expected, true, func() error { approvals++; return nil })
			if approvals != 0 || len(fake.calls) != 0 || statusCalls != 1 {
				t.Fatal("status failed through mutation or retry")
			}
			if fault == "none" {
				if err != nil || got.ParentIncarnationID != routerIncarnation {
					t.Fatal("valid status rejected", err)
				}
				return
			}
			kind := NetworkFailureDrift
			switch fault {
			case "denied", "identity drift", "cancel":
				kind = NetworkFailureProcess
			case "malformed":
				kind = NetworkFailureSchema
			}
			assertNetworkFailure(t, fault, err, kind, domain.MutationNotOccurred)
		})
	}
}
