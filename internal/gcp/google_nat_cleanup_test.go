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

func TestGoogleNATCleanup(t *testing.T) {
	for _, fault := range []string{"empty", "attached", "null", "unknown", "denied", "missing router", "quota", "identity drift", "router drift", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			intent, target := networkIntent(bootstrap.IntentNAT), networkTarget(t)
			authorization := networkAuthorization(intent, target.Preflight)
			c, fake := testNetworkClient(t)
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", networkTestAccount), identityProjectFixture, 200)
			c.googleIdentity = r
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			base, reads, nats := r.base, 0, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "cloudresourcemanager.googleapis.com" && nats > 0 && fault == "identity drift" {
					return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200), nil
				}
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				if req.Method != "GET" {
					t.Fatal("mutation")
				}
				if strings.HasSuffix(req.URL.Path, "/routers") {
					reads++
					rows := presentRouter
					if reads == 2 && fault == "router drift" {
						rows = strings.Replace(rows, `"network"`, `"interfaces":[{"name":"peer-link"}],"network"`, 1)
					}
					return inheritedRoleHTTPResponse(req, `{"items":`+rows+`}`, 200), nil
				}
				nats++
				if req.URL.Path != "/compute/v1/projects/example-project/regions/us-central1/routers/ctrldb-test-router" || req.URL.Query().Get("fields") != googleObservedNATFields {
					t.Fatal("unsafe NAT dependency read", req.URL.Path)
				}
				body, status := `{"nats":[]}`, 200
				switch fault {
				case "attached":
					body = `{"nats":` + presentNAT + `}`
				case "null":
					body = `{"nats":null}`
				case "unknown":
					body = `{"nats":[{"unrequested":true}]}`
				case "denied":
					status = 403
				case "missing router":
					status = 404
				case "quota":
					status = 429
				case "cancel":
					cancel()
					return nil, ctx.Err()
				}
				return inheritedRoleHTTPResponse(req, body, status), nil
			})
			_, err := c.CompensateStep(ctx, authorization, intent, networkStepResources(intent.Kind), target, createdRecords(authorization, intent, "test-router"))
			kind := NetworkFailureDrift
			switch fault {
			case "empty":
				kind = NetworkFailureUnsupported
			case "null", "unknown":
				kind = NetworkFailureSchema
			case "denied", "missing router", "quota", "identity drift", "cancel":
				kind = NetworkFailureProcess
			}
			assertNetworkFailure(t, fault, err, kind, domain.MutationNotOccurred)
			wantReads := 1
			if fault == "empty" || fault == "router drift" {
				wantReads = 2
			}
			if reads != wantReads || nats != 1 || len(fake.calls) != 0 {
				t.Fatal("retry, fallback or missing final router check", reads, nats, len(fake.calls))
			}
		})
	}
}
