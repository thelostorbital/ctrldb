// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

func TestGoogleSubnetCleanupSubnetInventory(t *testing.T) {
	for _, fault := range []string{"none", "late original", "late replacement", "late denied", "late project", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			claim, target, now, _ := durableCleanupKindFixture(t, bootstrap.IntentSubnet)
			c, sdk, mutationCalls := subnetCleanupProcessFixture(t, claim, now, "success")
			record, err := claim.Record()
			if err != nil || len(record.Resource.NetworkCreation.Routes) != 1 {
				t.Fatal("route custody fixture", err)
			}
			original := record.Resource.NetworkCreation
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", target.Account), identityProjectFixture, 200)
			c.googleIdentity = r
			operation, err := os.ReadFile(filepath.Join(sdk, "responses", "compute_operations_describe_operation-deletion"))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			base, subnetReads, operations := r.base, 0, 0
			// The numeric delete uses the official client; the emulation answers
			// it from the fixture's delete program (which records the mutation).
			deletes := &gcloudEmulation{t: t, config: sdk}
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "compute.googleapis.com" && req.Method == http.MethodDelete {
					return deletes.RoundTrip(req)
				}
				if req.URL.Host == "cloudresourcemanager.googleapis.com" && fault == "late project" && subnetReads == 1 {
					return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200), nil
				}
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				if req.Method != "GET" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("mutation or unbound project")
				}
				if req.URL.Path == "/compute/v1/projects/example-project/regions/"+networkTestRegion+"/operations/operation-deletion" {
					operations++
					return inheritedRoleHTTPResponse(req, string(operation), 200), nil
				}
				if req.URL.Path == "/compute/v1/projects/example-project/global/routes" {
					return inheritedRoleHTTPResponse(req, `{}`, 200), nil
				}
				if req.URL.Path != "/compute/v1/projects/example-project/aggregated/subnetworks" || req.URL.Query().Get("fields") != googleSubnetInventoryProjection || req.URL.Query().Get("maxResults") != "500" || req.URL.Query().Has("filter") {
					t.Fatalf("incomplete subnet inventory request: %s?%s", req.URL.Path, req.URL.RawQuery)
				}
				subnetReads++
				body, status := `{}`, 200
				if subnetReads == 2 {
					switch fault {
					case "late original", "late replacement":
						id := original.IncarnationID
						if fault == "late replacement" {
							id = "9999"
						}
						raw, marshalErr := json.Marshal(map[string]any{"items": map[string]any{"regions/" + networkTestRegion: map[string]any{"subnetworks": []subnetAbsenceWire{{ID: id, Name: filepath.Base(record.Resource.ProviderID), Region: "https://www.googleapis.com/compute/v1/projects/example-project/regions/" + networkTestRegion}}}}})
						if marshalErr != nil {
							t.Fatal(marshalErr)
						}
						body = string(raw)
					case "late denied":
						body = `{"error":{"message":"SYNTHETIC_SECRET"}}`
						status = 403
					case "cancel":
						cancel()
					}
				}
				return inheritedRoleHTTPResponse(req, body, status), nil
			})
			transport, checkPreflight := googleCleanupPreflightFixture(t, claim, bootstrap.IntentSubnet, sdk, r.base)
			r.base = transport
			result, err := c.CompensateNetworkClaim(ctx, claim, target)
			checkPreflight(true)
			if fault == "none" {
				if err != nil || !result.VerifiedAbsent {
					t.Fatal("subnet route absence failed", err)
				}
			} else if err == nil || result.VerifiedAbsent || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("unsafe absence accepted", err)
			}
			if result.Deletion == nil || result.Deletion.OperationID != "4001" || result.SubmissionRef.Descriptor.Generation == 0 || result.ResultRef.Descriptor.Generation == 0 {
				t.Fatal("original completion or durable uncertainty lost")
			}
			want := 2
			if fault == "late project" {
				want = 1
			}
			if subnetReads != want || operations != 1 {
				t.Fatal("readback reused or retried", subnetReads, operations)
			}
			legacyRoutes := 0
			for _, call := range commandLog(t, sdk) {
				if strings.Contains(call, "compute networks subnets list") && strings.Contains(call, "--format=json(id,name,region)") {
					t.Fatal("legacy subnet inventory fallback")
				}
				if strings.Contains(call, "compute routes list") {
					legacyRoutes++
				}
			}
			if legacyRoutes != 0 {
				t.Fatal("legacy route custody or absence fallback", legacyRoutes)
			}
			before, readErr := os.ReadFile(mutationCalls)
			if readErr != nil || strings.Count(string(before), `"requestId":"`+mustCleanupRequestID(t, claim)+`"`) != 1 {
				t.Fatal("delete dispatch changed", readErr)
			}
			// A replay can revalidate custody before the consumed dispatch claim
			// rejects it. Supply fresh reads; the mutation log must stay identical.
			r.base, _ = googleCleanupPreflightFixture(t, claim, bootstrap.IntentSubnet, sdk, r.base)
			if _, retryErr := c.CompensateNetworkClaim(context.Background(), claim, target); retryErr == nil {
				t.Fatal("consumed cleanup claim replayed")
			}
			after, readErr := os.ReadFile(mutationCalls)
			if readErr != nil || string(before) != string(after) {
				t.Fatal("second delete dispatched")
			}
		})
	}
}
