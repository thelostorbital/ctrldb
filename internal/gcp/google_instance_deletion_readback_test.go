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
	"time"
)

func TestGoogleInstanceDeletionReadback(t *testing.T) {
	creationFixture, _, _, _, _ := instanceReadbackFixture(t)
	deletionFixture, _, completed, received := instancePendingDeleteFixture(t)
	var canonical bytes.Buffer
	if json.Indent(&canonical, completed, "", "  ") != nil {
		t.Fatal("fixture")
	}
	canonical.WriteByte('\n')
	for _, fault := range []string{"none", "legacy", "other zone", "first replacement", "replacement", "original", "denied", "late denied", "partial", "regional", "operation", "creation", "canceled", "cancel page", "expired", "backward"} {
		t.Run(fault, func(t *testing.T) {
			creation, deletion := creationFixture, deletionFixture
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", deletion.target.Account), identityProjectFixture, 200)
			c, _, sdk := googleSnapshotClientFixture(t, r)
			c.reuseIdentities()
			at := received.Add(3 * time.Second)
			c.clock = func() time.Time { return at }
			until := received.Add(20 * time.Second)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			if fault == "creation" {
				creation.instanceID = "4999"
			}
			if fault == "legacy" {
				c.googleIdentity = nil
				installIdentitySnapshotSDK(t, c, sdk, "none")
				scriptResponse(t, sdk, "compute_operations_describe_operation-example", canonical.String(), 0)
				scriptResponseSequence(t, sdk, "compute_instances_list", "[]\n", "[]\n")
			}
			base := r.base
			opCalls, inventoryCalls := 0, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				if req.Method != "GET" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("unbound readback")
				}
				if strings.Contains(req.URL.Path, "/operations/") {
					opCalls++
					if opCalls != 1 || req.URL.Path != "/compute/v1/projects/example-project/zones/us-central1-a/operations/operation-example" || req.URL.Query().Get("fields") != instanceOperationProjection {
						t.Fatal("wrong original operation")
					}
					body := string(completed)
					if fault == "operation" {
						body = strings.Replace(body, `"id":"3001"`, `"id":"3002"`, 1)
					}
					return inheritedRoleHTTPResponse(req, body, 200), nil
				}
				inventoryCalls++
				if inventoryCalls > 2 || opCalls != 1 || req.URL.Path != "/compute/v1/projects/example-project/aggregated/instances" || req.URL.Query().Get("fields") != googleInstanceInventoryProjection || req.URL.Query().Get("includeAllScopes") != "true" || req.URL.Query().Get("maxResults") != "500" || len(req.URL.Query()) != 3 {
					t.Fatal("filtered/retried inventory")
				}
				body, status := `{}`, 200
				if fault == "denied" || (fault == "late denied" && inventoryCalls == 2) {
					status = 403
				}
				if fault == "first replacement" || ((fault == "replacement" || fault == "original") && inventoryCalls == 2) {
					id := "4999"
					if fault == "original" {
						id = creation.instanceID
					}
					body = instanceInventoryPage(instanceInventoryItem(id, creation.instanceName), "")
				}
				if fault == "other zone" {
					body = strings.ReplaceAll(instanceInventoryPage(instanceInventoryItem("4999", creation.instanceName), ""), "us-central1-a", "us-east1-b")
				}
				if fault == "partial" {
					body = `{"warning":{"code":"PARTIAL_SUCCESS"}}`
				}
				if fault == "regional" {
					body = `{"items":{"regions/us-central1":{"instances":[{"id":"4999","name":"regional-instance"}]}}}`
				}
				if fault == "cancel page" {
					cancel()
				}
				if fault == "expired" {
					at = until
				}
				if fault == "backward" {
					at = received
				}
				if status != 200 {
					body = `{"error":{"message":"SYNTHETIC_SECRET"}}`
				}
				return inheritedRoleHTTPResponse(req, body, status), nil
			})
			got, err := c.observeOriginalInstanceDeletion(ctx, deletion, creation, "123456789", until, time.Millisecond)
			success := fault == "none" || fault == "legacy" || fault == "other zone"
			if success {
				if err != nil || !bytes.Equal(got.operation, canonical.Bytes()) || len(got.inventory[0]) == 0 || len(got.inventory[1]) == 0 || !got.observedAt.Equal(at) {
					t.Fatal("complete readback changed", err)
				}
				if fault != "other zone" && (string(got.inventory[0]) != "[]\n" || string(got.inventory[1]) != "[]\n") {
					t.Fatal("canonical absence bytes")
				}
			} else if err == nil || !got.observedAt.IsZero() || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("unsafe readback", err)
			}
			wantOps, wantInventories := 1, 1
			switch fault {
			case "none", "other zone", "replacement", "original", "late denied":
				wantInventories = 2
			case "legacy", "creation", "canceled":
				wantOps, wantInventories = 0, 0
			case "operation":
				wantInventories = 0
			}
			if opCalls != wantOps || inventoryCalls != wantInventories {
				t.Fatal("reused, retried or premature read", opCalls, inventoryCalls)
			}
			if fault == "replacement" || fault == "original" || fault == "late denied" {
				if !bytes.Equal(got.operation, canonical.Bytes()) || string(got.inventory[0]) != "[]\n" || len(got.inventory[1]) != 0 {
					t.Fatal("partial evidence lost or overclaimed")
				}
			}
			log := strings.Join(providerCommandLog(t, sdk), "\n")
			if fault == "legacy" {
				if strings.Count(log, "instances list") != 2 {
					t.Fatal("legacy inventory freshness")
				}
			} else if strings.Contains(log, "instances list") || strings.Contains(log, "operations describe") {
				t.Fatal("legacy fallback")
			}
			if strings.Contains(log, " create ") || strings.Contains(log, " delete ") {
				t.Fatal("readback mutation")
			}
		})
	}
}
