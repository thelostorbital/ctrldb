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

func TestGoogleInsertionClientAmbiguity(t *testing.T) {
	for _, fault := range []string{"none", "denied", "late denied", "malformed", "empty", "duplicate", "wrong target", "wrong user", "wrong type", "pending", "provider error", "old insertion", "final identity", "initial identity", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			intent, target := networkIntent(bootstrap.IntentNetwork), networkTarget(t)
			resources, e := expectedNetworkResources(intent, networkStepResources(intent.Kind), target)
			if e != nil {
				t.Fatal(e)
			}
			c, fake := testNetworkClient(t, ok(networkCreationFixture()))
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", networkTestAccount), identityProjectFixture, 200)
			c.googleIdentity = r
			base, insertions := r.base, 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "cloudresourcemanager.googleapis.com" && ((fault == "initial identity" && len(fake.calls) > 0) || (fault == "final identity" && insertions > 0)) {
					if fault == "initial identity" {
						return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityProjectFixture, "ACTIVE", "DELETE_REQUESTED"), 200), nil
					}
					return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200), nil
				}
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				// The one insertion reaches the scripted network fake through the
				// official client; reads below stay scripted per fault.
				if res, ok := simulateNativeNetworkWrite(t, req, fake); ok {
					return res, nil
				}
				if strings.HasSuffix(req.URL.Path, "/routes") {
					if insertions == 0 {
						return inheritedRoleHTTPResponse(req, `{"items":[]}`, 200), nil
					}
					return inheritedRoleHTTPResponse(req, `{"items":`+networkRoutesFixture()+`}`, 200), nil
				}
				if !strings.HasPrefix(req.URL.Query().Get("filter"), "(targetId eq ") {
					return inheritedRoleHTTPResponse(req, `{"items":[]}`, 200), nil
				}
				insertions++
				rows := networkInsertionFixture()
				status := 200
				switch fault {
				case "denied":
					status = 403
					rows = `[]`
				case "late denied":
					if insertions == 1 {
						return inheritedRoleHTTPResponse(req, `{"nextPageToken":"second"}`, 200), nil
					}
					status = 403
					rows = `[]`
				case "malformed":
					rows = `null`
				case "empty":
					rows = `[]`
				case "duplicate":
					rows = strings.TrimSuffix(rows, "]") + "," + strings.TrimPrefix(rows, "[")
				case "wrong target":
					rows = strings.ReplaceAll(rows, `"targetId":"1001"`, `"targetId":"9999"`)
				case "wrong user":
					rows = strings.ReplaceAll(rows, networkTestAccount, "other@example.invalid")
				case "wrong type":
					rows = strings.ReplaceAll(rows, `"operationType":"insert"`, `"operationType":"delete"`)
				case "pending":
					rows = strings.ReplaceAll(rows, `"status":"DONE"`, `"status":"RUNNING"`)
				case "provider error":
					rows = strings.ReplaceAll(rows, `"status":"DONE"`, `"status":"DONE","error":{"errors":[{"code":"FAILED"}]}`)
				case "old insertion":
					rows = strings.ReplaceAll(rows, `"insertTime":"`+fixedClock().Format("2006-01-02T15:04:05Z07:00")+`"`, `"insertTime":"2000-01-01T00:00:00Z"`)
				case "cancel":
					cancel()
					return nil, req.Context().Err()
				}
				return inheritedRoleHTTPResponse(req, `{"items":`+rows+`}`, status), nil
			})
			approvals := 0
			proof, err := c.createNetworkResource(ctx, resources[0], func() error { approvals++; return nil })
			if approvals != 1 || countCreates(fake.calls) != 1 || len(fake.calls) != 1 {
				t.Fatal("mutation repeated or fallback")
			}
			if fault == "none" {
				if err != nil || proof == nil || proof.IncarnationID != networkIncarnation || proof.OperationID != "2001" || len(proof.Routes) != 1 {
					t.Fatal("original custody lost", err)
				}
			} else {
				assertNetworkFailure(t, fault, err, NetworkFailureUnverified, domain.MutationUnknown)
				if proof != nil {
					t.Fatal("unverified insertion conferred ownership")
				}
			}
			want := 1
			if fault == "initial identity" {
				want = 0
			}
			if fault == "late denied" {
				want = 2
			}
			if insertions != want {
				t.Fatal("unexpected insertion retry", insertions)
			}
		})
	}
}
