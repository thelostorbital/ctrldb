// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestGoogleNumericSubnetPending(t *testing.T) {
	for _, fault := range []string{"empty", "paged empty", "present", "missing id", "zero id", "unknown field", "denied", "quota", "late denied", "malformed", "duplicate key", "warning", "cycle", "identity drift", "cancel", "expired"} {
		t.Run(fault, func(t *testing.T) {
			expected := networkSubnetRouteTarget(t)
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
				if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/regions/"+expected.command.region+"/operations" || req.URL.Query().Get("filter") != "(targetId eq 18446744073709551615)(status ne DONE)" || req.URL.Query().Get("fields") != "items(id),nextPageToken,warning(code)" {
					t.Fatal("unsafe numeric pending request")
				}
				body, status := `{}`, 200
				switch fault {
				case "present":
					body = `{"items":[{"id":"18446744073709551615"}]}`
				case "missing id":
					body = `{"items":[{}]}`
				case "zero id":
					body = `{"items":[{"id":"0"}]}`
				case "unknown field":
					body = `{"items":[{"id":"42","status":"DONE"}]}`
				case "denied":
					status = 403
				case "quota":
					status = 429
				case "malformed":
					body = `{"items":null}`
				case "duplicate key":
					body = `{"items":[],"items":[]}`
				case "warning":
					body = `{"warning":{"code":"UNREACHABLE"}}`
				case "cycle":
					body = `{"nextPageToken":"same"}`
				case "cancel":
					cancel()
					return nil, ctx.Err()
				case "paged empty", "late denied":
					if calls%2 == 1 {
						body = `{"nextPageToken":"second"}`
					} else {
						if req.URL.Query().Get("pageToken") != "second" {
							t.Fatal("pagination")
						}
						if fault == "late denied" {
							status = 403
						}
					}
				}
				return inheritedRoleHTTPResponse(req, body, status), nil
			})
			err := c.requireNoNumericSubnetOperations(ctx, expected, "18446744073709551615")
			positive := fault == "empty" || fault == "paged empty"
			want := 1
			if fault == "paged empty" || fault == "late denied" || fault == "cycle" {
				want = 2
			}
			if fault == "expired" {
				want = 0
			}
			if positive {
				if err != nil {
					t.Fatal(err)
				}
				if err = c.requireNoNumericSubnetOperations(ctx, expected, "18446744073709551615"); err != nil {
					t.Fatal(err)
				}
				want *= 2
			} else {
				assertNetworkFailure(t, fault, err, NetworkFailureDrift, domain.MutationNotOccurred)
			}
			if calls != want || len(fake.calls) != 0 {
				t.Fatal("retry, cache or fallback", calls, len(fake.calls))
			}
		})
	}
}

func TestGoogleNumericSubnetPendingSelectors(t *testing.T) {
	for _, fault := range []string{"invalid id", "mixed insertion", "mixed operation", "global"} {
		t.Run(fault, func(t *testing.T) {
			r, counts := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			scope := googleOperationScope{kind: "regions", location: "us-central1"}
			id, insertion, operation := "1001", "", ""
			switch fault {
			case "invalid id":
				id = "18446744073709551616"
			case "mixed insertion":
				insertion = "1002"
			case "mixed operation":
				operation = "1003"
			case "global":
				scope = googleOperationScope{kind: "global"}
			}
			_, err := r.selectedOperationInventory(context.Background(), googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"}, scope, "projects/example-project/regions/us-central1/subnetworks/example-subnet", googleOperationSelection{insertionID: insertion, operationID: operation, pendingID: id})
			if err == nil || counts[1] != 0 || counts[2] != 0 {
				t.Fatal("invalid selector dispatched")
			}
		})
	}
}
