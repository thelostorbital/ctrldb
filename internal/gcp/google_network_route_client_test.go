// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

func TestGoogleNetworkRouteClientCreationCustody(t *testing.T) {
	intent, target := networkIntent(bootstrap.IntentNetwork), networkTarget(t)
	authorization := networkAuthorization(intent, target.Preflight)
	legacy, _ := testNetworkClient(t, createScript(intent.Kind)...)
	want, err := legacy.ApplyStep(context.Background(), authorization, intent, networkStepResources(intent.Kind), target)
	if err != nil {
		t.Fatal("legacy reference", err)
	}
	for _, fault := range []string{"none", "preflight denied", "preflight malformed", "preflight occupied", "preflight late page denied", "preflight final identity", "readback denied", "readback malformed", "readback missing", "readback changed priority", "readback identity", "late cancel", "approval", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			var script []networkFakeStep
			for i, step := range createScript(intent.Kind) {
				if i == 3 {
					script = append(script, step)
				}
			}
			c, fake := testNetworkClient(t, script...)
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", networkTestAccount), identityProjectFixture, 200)
			c.googleIdentity = r
			base, calls, networkCalls := r.base, 0, 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "cloudresourcemanager.googleapis.com" && (fault == "preflight final identity" && calls == 1 || fault == "readback identity" && calls == 2) {
					return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200), nil
				}
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				if res, ok := simulateNativeNetworkWrite(t, req, fake); ok {
					return res, nil
				}
				if strings.HasSuffix(req.URL.Path, "/networks") {
					networkCalls++
					rows := "[]"
					if networkCalls == 2 {
						rows = presentNetwork
					}
					if networkCalls > 2 {
						t.Fatal("network observation retried")
					}
					return inheritedRoleHTTPResponse(req, `{"items":`+rows+`}`, 200), nil
				}
				if strings.HasSuffix(req.URL.Path, "/operations") {
					if strings.HasPrefix(req.URL.Query().Get("filter"), "(targetId eq ") {
						return inheritedRoleHTTPResponse(req, `{"items":`+networkInsertionFixture()+`}`, 200), nil
					}
					return inheritedRoleHTTPResponse(req, `{"items":[]}`, 200), nil
				}
				calls++
				if req.Method != http.MethodGet || req.URL.Path != "/compute/v1/projects/example-project/global/routes" || req.URL.Query().Get("fields") != googleNetworkRoutesProjection || req.URL.Query().Get("filter") != googleSubnetRoutesFilter("projects/example-project/global/networks/ctrldb-test-vpc") || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("unsafe route request")
				}
				body, status := `{"items":[]}`, 200
				if calls == 2 {
					body = `{"items":` + networkRoutesFixture() + `}`
				}
				if fault == "preflight late page denied" {
					if calls == 1 {
						body = `{"nextPageToken":"second"}`
					} else {
						status = 403
						body = `{"error":{"message":"SYNTHETIC_SECRET"}}`
					}
				}
				switch calls {
				case 1:
					switch fault {
					case "preflight denied":
						status = 403
						body = `{"error":{"message":"SYNTHETIC_SECRET"}}`
					case "preflight malformed":
						body = "{"
					case "preflight occupied":
						body = `{"items":` + networkRoutesFixture() + `}`
					case "late cancel":
						cancel()
					}
				case 2:
					switch fault {
					case "readback denied":
						status = 403
						body = `{"error":{"message":"SYNTHETIC_SECRET"}}`
					case "readback malformed":
						body = "{"
					case "readback missing":
						body = `{"items":[]}`
					case "readback changed priority":
						body = strings.ReplaceAll(body, `"priority":1000`, `"priority":999`)
					}
				default:
					t.Fatal("unexpected retry")
				}
				return inheritedRoleHTTPResponse(req, body, status), nil
			})
			auth := authorization
			if fault == "approval" {
				auth.EnvelopeBindingSHA256 = ""
			}
			got, err := c.ApplyStep(ctx, auth, intent, networkStepResources(intent.Kind), target)
			if fault == "none" {
				a, _ := json.Marshal(got)
				b, _ := json.Marshal(want)
				if err != nil || !bytes.Equal(a, b) || calls != 2 || countCreates(fake.calls) != 1 || len(fake.script) != 0 {
					t.Fatal("canonical creation custody changed", err)
				}
			} else if strings.HasPrefix(fault, "readback") {
				assertNetworkFailure(t, fault, err, NetworkFailureUnverified, domain.MutationOccurred)
				if len(got.Created) != 1 || got.Created[0].IncarnationID != networkIncarnation || got.Created[0].CreationEvidence == nil || len(got.Created[0].CreationEvidence.Routes) != 0 || calls != 2 || countCreates(fake.calls) != 1 {
					t.Fatal("original creation custody lost or mutation repeated")
				}
			} else {
				if err == nil || len(got.Created) != 0 {
					t.Fatal("admission failure accepted")
				}
				assertNoCreate(t, fake.calls)
				if fault == "preflight denied" || fault == "preflight late page denied" || fault == "preflight final identity" || fault == "late cancel" {
					assertNetworkFailure(t, fault, err, NetworkFailureProcess, domain.MutationNotOccurred)
				}
				if fault == "preflight malformed" || fault == "preflight occupied" {
					assertNetworkFailure(t, fault, err, NetworkFailureUnverified, domain.MutationNotOccurred)
				}
				wantCalls := 1
				switch fault {
				case "approval", "canceled":
					wantCalls = 0
				case "preflight late page denied":
					wantCalls = 2
				}
				if calls != wantCalls {
					t.Fatal("read retry or late admission", calls)
				}
			}
			for _, args := range fake.calls {
				if strings.Contains(strings.Join(args, " "), "routes list") {
					t.Fatal("legacy route fallback")
				}
			}
			if err != nil && strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("provider diagnostic leaked")
			}
		})
	}
}

func TestGoogleNetworkRouteClientReadbackMatchesLegacy(t *testing.T) {
	intent, target := networkIntent(bootstrap.IntentNetwork), networkTarget(t)
	rows, err := expectedNetworkResources(intent, networkStepResources(intent.Kind), target)
	if err != nil || len(rows) != 1 {
		t.Fatal("target fixture")
	}
	expected := rows[0]
	creation := NetworkCreationEvidence{InsertTime: fixedClock(), EndTime: fixedClock()}
	legacy, _ := testNetworkClient(t, ok(networkRoutesFixture()))
	want, err := legacy.observeCreatedNetworkRoutes(context.Background(), expected, creation)
	if err != nil {
		t.Fatal(err)
	}
	c, fake := testNetworkClient(t)
	r, counts := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", networkTestAccount), identityProjectFixture, 200)
	c.googleIdentity = r
	base, calls := r.base, 0
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" {
			return base.RoundTrip(req)
		}
		calls++
		return inheritedRoleHTTPResponse(req, `{"items":`+networkRoutesFixture()+`}`, 200), nil
	})
	for range 2 {
		got, err := c.observeCreatedNetworkRoutes(context.Background(), expected, creation)
		a, _ := json.Marshal(got)
		b, _ := json.Marshal(want)
		if err != nil || !bytes.Equal(a, b) {
			t.Fatal("readback parity", err)
		}
	}
	if calls != 2 || counts[2] != 6 || len(fake.calls) != 0 {
		t.Fatal("fresh identity brackets or transport selection changed", calls, counts)
	}
}
