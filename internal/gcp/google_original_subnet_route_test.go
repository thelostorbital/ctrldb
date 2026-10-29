// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"net/http"
	"strings"
	"testing"
	"time"
)

func originalSubnetRouteFixture(t *testing.T) (expectedNetworkResource, NetworkCreationEvidence, string) {
	t.Helper()
	expected := networkSubnetRouteTarget(t)
	var routes []networkRouteWire
	if json.Unmarshal([]byte(subnetRoutesFixture()), &routes) != nil {
		t.Fatal("fixture")
	}
	proof := NetworkCreationEvidence{InsertTime: fixedClock(), EndTime: fixedClock()}
	for _, route := range routes {
		if route.NextHopNetwork != "" {
			e, err := verifySubnetRoute(route, expected, proof)
			if err != nil {
				t.Fatal(err)
			}
			proof.Routes = []NetworkRouteEvidence{e}
			raw, err := json.Marshal([]networkRouteWire{route})
			if err != nil {
				t.Fatal(err)
			}
			return expected, proof, string(raw)
		}
	}
	t.Fatal("missing subnet route")
	return expected, proof, ""
}

func TestGoogleOriginalSubnetRouteCustody(t *testing.T) {
	for _, fault := range []string{"none", "paged", "max id", "missing", "duplicate", "changed id", "changed name", "changed timestamp", "changed network", "changed destination", "changed priority", "malformed", "denied", "quota", "late denied", "cycle", "identity drift", "cancel", "expired"} {
		t.Run(fault, func(t *testing.T) {
			expected, proof, wire := originalSubnetRouteFixture(t)
			if fault == "max id" {
				wire = strings.ReplaceAll(wire, proof.Routes[0].IncarnationID, "18446744073709551615")
				proof.Routes[0].IncarnationID = "18446744073709551615"
			}
			legacy, _ := testNetworkClient(t, ok(wire))
			if err := legacy.requireOriginalSubnetRoute(context.Background(), expected, proof); err != nil {
				t.Fatal("legacy fixture", err)
			}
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
			base, calls := r.base, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "cloudresourcemanager.googleapis.com" && calls > 0 && fault == "identity drift" {
					return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200), nil
				}
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/global/routes" || req.URL.Query().Get("filter") != "id eq "+proof.Routes[0].IncarnationID || req.URL.Query().Get("fields") != googleSubnetRoutesProjection || req.URL.Query().Get("maxResults") != "500" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("unsafe route request")
				}
				body, status := `{"items":`+wire+`}`, 200
				switch fault {
				case "paged":
					if calls == 1 {
						body = `{"nextPageToken":"second"}`
					} else if req.URL.Query().Get("pageToken") != "second" {
						t.Fatal("lost page token")
					}
				case "missing":
					body = `{}`
				case "duplicate":
					body = `{"items":[` + wire[1:len(wire)-1] + `,` + wire[1:len(wire)-1] + `]}`
				case "changed id":
					body = strings.ReplaceAll(body, proof.Routes[0].IncarnationID, "987654321")
				case "changed name":
					body = strings.ReplaceAll(body, proof.Routes[0].Name, "default-route-other")
				case "changed timestamp":
					body = strings.ReplaceAll(body, proof.Routes[0].CreationTime.Format(time.RFC3339), proof.Routes[0].CreationTime.Add(time.Second).Format(time.RFC3339))
				case "changed network":
					body = strings.ReplaceAll(body, expected.vpc, "other-network")
				case "changed destination":
					body = strings.ReplaceAll(body, expected.cidr, "10.99.0.0/24")
				case "changed priority":
					body = strings.ReplaceAll(body, `"priority":0`, `"priority":1`)
				case "malformed":
					body = `{"items":null}`
				case "denied":
					status = 403
				case "quota":
					status = 429
				case "late denied":
					if calls == 1 {
						body = `{"nextPageToken":"second"}`
					} else {
						status = 403
					}
				case "cycle":
					body = `{"nextPageToken":"same"}`
				case "cancel":
					cancel()
					return nil, ctx.Err()
				}
				return inheritedRoleHTTPResponse(req, body, status), nil
			})
			err := c.requireOriginalSubnetRoute(ctx, expected, proof)
			want := 1
			if fault == "late denied" || fault == "cycle" || fault == "paged" {
				want = 2
			}
			if fault == "expired" {
				want = 0
			}
			if calls != want || len(fake.calls) != 0 {
				t.Fatal("retry, fallback or mutation", calls, len(fake.calls))
			}
			if fault == "none" || fault == "paged" || fault == "max id" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			kind := NetworkFailureUnverified
			switch fault {
			case "denied", "quota", "late denied", "identity drift", "cancel", "expired":
				kind = NetworkFailureProcess
			}
			assertNetworkFailure(t, fault, err, kind, domain.MutationNotOccurred)
		})
	}
}

func TestGoogleOriginalSubnetRouteSelectorRejection(t *testing.T) {
	for _, id := range []string{"0", "-1", "123 OR id eq 456", "18446744073709551616"} {
		r, counts := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
		raw, err := r.selectedProjectRoutes(context.Background(), googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"}, fictionalRouteNetwork, false, id)
		if err == nil || len(raw) != 0 || counts[1] != 0 || counts[2] != 0 {
			t.Fatal("invalid selector dispatched")
		}
	}
	r, counts := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	if _, err := r.selectedProjectRoutes(context.Background(), googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"}, fictionalRouteNetwork, true, "123"); err == nil || counts[1] != 0 || counts[2] != 0 {
		t.Fatal("mixed mask accepted")
	}
}
