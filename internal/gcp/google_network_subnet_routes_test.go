// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/auth"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

func networkSubnetRouteTarget(t *testing.T) expectedNetworkResource {
	t.Helper()
	intent := networkIntent(bootstrap.IntentSubnet)
	rows, err := expectedNetworkResources(intent, networkStepResources(intent.Kind), networkTarget(t))
	if err != nil || len(rows) != 1 {
		t.Fatal("subnet fixture", err)
	}
	return rows[0]
}

func TestGoogleNetworkSubnetRouteEvidenceMatchesLegacy(t *testing.T) {
	expected := networkSubnetRouteTarget(t)
	legacy, _ := testNetworkClient(t, ok(networkRoutesFixture()), ok(subnetRoutesFixture()))
	baseline, err := legacy.subnetRouteBaseline(context.Background(), expected)
	if err != nil {
		t.Fatal(err)
	}
	creation := NetworkCreationEvidence{InsertTime: fixedClock(), EndTime: fixedClock()}
	want, err := legacy.observeCreatedSubnetRoutes(context.Background(), expected, creation, baseline)
	if err != nil {
		t.Fatal(err)
	}
	c, fake := testNetworkClient(t)
	r, identities := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", networkTestAccount), identityProjectFixture, 200)
	c.googleIdentity = r
	base, calls := r.base, 0
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" {
			return base.RoundTrip(req)
		}
		if req.Method != http.MethodGet || req.URL.Path != "/compute/v1/projects/example-project/global/routes" || req.URL.Query().Get("fields") != googleSubnetRoutesProjection || req.URL.Query().Get("filter") != googleSubnetRoutesFilter("projects/example-project/global/networks/ctrldb-test-vpc") || req.Header.Get("X-Goog-User-Project") != "example-project" {
			t.Fatal("route scope changed")
		}
		wire := networkRoutesFixture()
		if calls%2 == 1 {
			wire = subnetRoutesFixture()
		}
		calls++
		return inheritedRoleHTTPResponse(req, `{"items":`+wire+`}`, 200), nil
	})
	for range 2 {
		gotBaseline, err := c.subnetRouteBaseline(context.Background(), expected)
		a, _ := json.Marshal(gotBaseline)
		b, _ := json.Marshal(baseline)
		if err != nil || !bytes.Equal(a, b) {
			t.Fatal("baseline canonical evidence changed", err)
		}
		got, err := c.observeCreatedSubnetRoutes(context.Background(), expected, creation, gotBaseline)
		a, _ = json.Marshal(got)
		b, _ = json.Marshal(want)
		if err != nil || !bytes.Equal(a, b) {
			t.Fatal("created route evidence changed", err)
		}
	}
	if calls != 4 || identities[2] != 12 || len(fake.calls) != 0 {
		t.Fatal("fresh identity brackets, route reads or transport selection changed", calls, identities, len(fake.calls))
	}
}

func TestGoogleNetworkSubnetRouteFailures(t *testing.T) {
	expected := networkSubnetRouteTarget(t)
	for _, created := range []bool{false, true} {
		for _, fault := range []string{"denied", "quota", "unavailable", "transport", "malformed", "unknown", "missing route", "wrong network", "changed baseline", "canceled", "expired", "late cancellation", "late identity", "initial identity"} {
			t.Run(networkSubnetRouteMode(created)+"/"+fault, func(t *testing.T) {
				c, fake := testNetworkClient(t)
				r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", networkTestAccount), identityProjectFixture, 200)
				c.googleIdentity = r
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if fault == "expired" {
					var stop context.CancelFunc
					ctx, stop = context.WithDeadline(ctx, time.Now().Add(-time.Second))
					defer stop()
				}
				if fault == "canceled" {
					cancel()
				}
				base, calls := r.base, 0
				r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.URL.Host == "cloudresourcemanager.googleapis.com" && (fault == "initial identity" || fault == "late identity" && calls > 0) {
						return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityProjectFixture, "ACTIVE", "DELETE_REQUESTED"), 200), nil
					}
					if req.URL.Host != "compute.googleapis.com" {
						return base.RoundTrip(req)
					}
					calls++
					if req.Method != http.MethodGet || calls != 1 {
						t.Fatal("mutation or read retry")
					}
					wire, status := networkRoutesFixture(), 200
					if created {
						wire = subnetRoutesFixture()
					}
					body := `{"items":` + wire + `}`
					switch fault {
					case "denied", "quota", "unavailable":
						status = map[string]int{"denied": 403, "quota": 429, "unavailable": 503}[fault]
						body = `{"error":{"message":"SYNTHETIC_SECRET"}}`
					case "transport":
						return nil, errors.New("SYNTHETIC_SECRET")
					case "malformed":
						body = "{"
					case "unknown":
						body = `{"extra":true,` + body[1:]
					case "missing route":
						body = `{"items":[]}`
					case "wrong network":
						body = strings.ReplaceAll(body, "ctrldb-test-vpc", "foreign-network")
					case "changed baseline":
						body = strings.ReplaceAll(body, `"priority":1000`, `"priority":999`)
					case "late cancellation":
						cancel()
					}
					return inheritedRoleHTTPResponse(req, body, status), nil
				})
				var err error
				if created {
					var baseline []networkRouteWire
					if json.Unmarshal([]byte(networkRoutesFixture()), &baseline) != nil {
						t.Fatal("baseline fixture")
					}
					var got []NetworkRouteEvidence
					got, err = c.observeCreatedSubnetRoutes(ctx, expected, NetworkCreationEvidence{InsertTime: fixedClock(), EndTime: fixedClock()}, baseline)
					if len(got) != 0 {
						t.Fatal("partial evidence")
					}
				} else {
					var got []networkRouteWire
					got, err = c.subnetRouteBaseline(ctx, expected)
					if len(got) != 0 {
						t.Fatal("partial baseline")
					}
				}
				kind := NetworkFailureProcess
				if fault == "malformed" || fault == "unknown" || fault == "missing route" || fault == "wrong network" || fault == "changed baseline" {
					kind = NetworkFailureUnverified
				}
				assertNetworkFailure(t, fault, err, kind, domain.MutationNotOccurred)
				if strings.Contains(err.Error(), "SYNTHETIC_SECRET") || len(fake.calls) != 0 {
					t.Fatal("secret disclosure or fallback")
				}
				wantCalls := 1
				if fault == "initial identity" || fault == "canceled" || fault == "expired" {
					wantCalls = 0
				}
				if calls != wantCalls {
					t.Fatal("dispatch after rejection", calls)
				}
			})
		}
	}
}

func networkSubnetRouteMode(created bool) string {
	if created {
		return "created"
	}
	return "baseline"
}

func TestGoogleNetworkSubnetRouteApplyCustody(t *testing.T) {
	for _, fault := range []string{"none", "baseline denied", "created denied", "approval"} {
		t.Run(fault, func(t *testing.T) {
			intent, target := networkIntent(bootstrap.IntentSubnet), networkTarget(t)
			// Reads use the selected Go client; only creation remains on this fixture runner.
			c, fake := testNetworkClient(t, ok(subnetCreationFixture()))
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", networkTestAccount), identityProjectFixture, 200)
			c.googleIdentity = r
			base, calls, observations := r.base, 0, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				if res, ok := simulateNativeNetworkWrite(t, req, fake); ok {
					return res, nil
				}
				if strings.HasSuffix(req.URL.Path, "/aggregated/subnetworks") {
					return inheritedRoleHTTPResponse(req, `{"items":{}}`, 200), nil
				}
				if strings.HasSuffix(req.URL.Path, "/subnetworks") {
					observations++
					rows := "[]"
					if observations == 2 {
						rows = presentSubnet
					}
					if observations > 2 {
						t.Fatal("unexpected observation retry")
					}
					return inheritedRoleHTTPResponse(req, `{"items":`+rows+`}`, 200), nil
				}
				if strings.HasSuffix(req.URL.Path, "/operations") {
					if strings.HasPrefix(req.URL.Query().Get("filter"), "(targetId eq ") {
						return inheritedRoleHTTPResponse(req, `{"items":`+subnetInsertionFixture()+`}`, 200), nil
					}
					return inheritedRoleHTTPResponse(req, `{"items":[]}`, 200), nil
				}
				calls++
				if req.Method != http.MethodGet || !strings.HasSuffix(req.URL.Path, "/routes") || calls > 2 {
					t.Fatal("unsafe route dispatch")
				}
				if fault == "baseline denied" || fault == "created denied" && calls == 2 {
					return inheritedRoleHTTPResponse(req, `{"error":{"message":"SYNTHETIC_SECRET"}}`, 403), nil
				}
				wire := networkRoutesFixture()
				if calls == 2 {
					wire = subnetRoutesFixture()
				}
				return inheritedRoleHTTPResponse(req, `{"items":`+wire+`}`, 200), nil
			})
			authorization := networkAuthorization(intent, target.Preflight)
			if fault == "approval" {
				authorization.EnvelopeBindingSHA256 = ""
			}
			result, err := c.ApplyStep(context.Background(), authorization, intent, networkStepResources(intent.Kind), target)
			switch fault {
			case "none":
				if err != nil || len(result.Created) != 1 || result.Created[0].IncarnationID != subnetIncarnation || result.Created[0].CreationEvidence == nil || len(result.Created[0].CreationEvidence.Routes) != 1 || countCreates(fake.calls) != 1 || calls != 2 {
					t.Fatal("original subnet creation custody lost", err)
				}
			case "created denied":
				assertNetworkFailure(t, fault, err, NetworkFailureUnverified, domain.MutationOccurred)
				if len(result.Created) != 1 || result.Created[0].IncarnationID != subnetIncarnation || result.Created[0].CreationEvidence == nil || len(result.Created[0].CreationEvidence.Routes) != 0 || countCreates(fake.calls) != 1 || calls != 2 {
					t.Fatal("original partial custody lost or mutation repeated")
				}
			default:
				if err == nil || len(result.Created) != 0 {
					t.Fatal("failed admission returned creation evidence")
				}
				assertNoCreate(t, fake.calls)
				if fault == "approval" && (len(fake.calls) != 0 || calls != 0) || fault == "baseline denied" && calls != 1 {
					t.Fatal("dispatch after failed admission")
				}
			}
		})
	}
}

func TestGoogleSubnetRouteReadErrorContract(t *testing.T) {
	for _, fault := range []string{"denied", "late denied", "transport", "malformed", "oversized"} {
		t.Run(fault, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base, calls := r.base, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				switch fault {
				case "transport":
					return nil, errors.New("SYNTHETIC_SECRET")
				case "malformed":
					return inheritedRoleHTTPResponse(req, "{", 200), nil
				case "oversized":
					return inheritedRoleHTTPResponse(req, strings.Repeat(" ", int(readStdoutLimit)+1), 200), nil
				case "late denied":
					if calls == 1 {
						return inheritedRoleHTTPResponse(req, `{"nextPageToken":"second"}`, 200), nil
					}
				}
				return inheritedRoleHTTPResponse(req, `{"error":{"message":"SYNTHETIC_SECRET"}}`, 403), nil
			})
			c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
			raw, err := c.readSubnetRoutes(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}, fictionalRouteNetwork)
			var read *ReadError
			var process *googleSubnetRoutesProcessError
			if len(raw) != 0 || !errors.As(err, &read) || read.kind != ReadFailureSchema || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("existing ReadError contract changed", err)
			}
			if errors.As(err, &process) != (fault != "malformed") {
				t.Fatal("failed read conflated with invalid evidence", err)
			}
			want := 1
			if fault == "late denied" {
				want = 2
			}
			if calls != want {
				t.Fatal("unexpected dispatches", calls)
			}
		})
	}
}

type networkSubnetRouteTokenProvider struct{ calls atomic.Int32 }

func (p *networkSubnetRouteTokenProvider) Token(context.Context) (*auth.Token, error) {
	if p.calls.Add(1) > 2 {
		return nil, errors.New("SYNTHETIC_SECRET")
	}
	return &auth.Token{Value: "fictional-access", Type: "Bearer"}, nil
}

func TestGoogleSubnetRouteAuthenticationBeforeDispatch(t *testing.T) {
	r, counts := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	target := googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"}
	creds, err := r.credentials(target)
	if err != nil {
		t.Fatal(err)
	}
	provider := &networkSubnetRouteTokenProvider{}
	creds.TokenProvider = provider
	// Each official HTTP client wraps this provider separately. Identity GETs
	// receive valid credentials; the subsequent Routes.List authentication fails
	// before the route transport is called.
	raw, err := r.subnetRoutes(context.Background(), target, fictionalRouteNetwork)
	var process *googleSubnetRoutesProcessError
	var read *ReadError
	if len(raw) != 0 || !errors.As(err, &process) || !errors.As(err, &read) || read.kind != ReadFailureSchema || strings.Contains(err.Error(), "SYNTHETIC_SECRET") || counts[1] != 1 || counts[2] != 1 || provider.calls.Load() != 3 {
		t.Fatal("pre-dispatch authentication failure lost", err, counts, provider.calls.Load())
	}
}
