// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestGoogleInstanceDiskDeletionReadback(t *testing.T) {
	originalCreation, originalDeletion, originalVM, originalDisks, received := instanceDiskDeletionFixture(t)
	for _, tc := range []struct {
		name            string
		calls, retained int
		success         bool
	}{
		{"none", 4, 15, true}, {"legacy", 0, 15, true}, {"other zone", 4, 15, true},
		{"VM replacement", 1, 0, false}, {"VM denied", 1, 0, false}, {"VM partial", 1, 0, false},
		{"boot retained", 2, 1, false}, {"data retained", 2, 1, false}, {"data replacement", 2, 1, false}, {"disk denied", 2, 1, false}, {"disk partial", 2, 1, false},
		{"second VM replacement", 3, 3, false}, {"second disk replacement", 4, 7, false}, {"late denied", 4, 7, false},
		{"cancel VM", 1, 0, false}, {"cancel disk", 2, 1, false}, {"expired", 2, 3, false}, {"backward", 2, 3, false},
		{"wrong attachment", 0, 0, false}, {"later incarnation", 0, 0, false}, {"wrong VM proof", 0, 0, false}, {"wrong operation", 0, 0, false},
		{"project", 0, 0, false}, {"canceled", 0, 0, false}, {"initial expired", 0, 0, false}, {"unbounded", 0, 0, false}, {"interval", 0, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			creation, deletion, vm, disks := originalCreation, originalDeletion, originalVM, originalDisks
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", disks.Account), identityProjectFixture, 200)
			c, _, sdk := googleSnapshotClientFixture(t, r)
			c.reuseIdentities()
			at := received.Add(3 * time.Second)
			until := received.Add(20 * time.Second)
			interval := time.Millisecond
			project := "123456789"
			c.clock = func() time.Time { return at }
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch tc.name {
			case "wrong attachment":
				disks.Data.Name = "other-disk"
			case "later incarnation":
				disks.Data.CreatedAt = disks.Instance.CreatedAt.Add(time.Second)
			case "wrong VM proof":
				vm.inventory[1] = []byte(`[{"id":"4001","name":"` + creation.instanceName + `","zone":"` + instanceInventoryZone + `"}]`)
			case "wrong operation":
				vm.operation = bytes.Replace(vm.operation, []byte(`"id":"3001"`), []byte(`"id":"3002"`), 1)
			case "project":
				project = "987654321"
			case "canceled":
				cancel()
			case "initial expired":
				at = until
			case "unbounded":
				until = vm.observedAt.Add(16 * time.Minute)
			case "interval":
				interval = 2 * time.Second
			}
			if tc.name == "legacy" {
				c.googleIdentity = nil
				installIdentitySnapshotSDK(t, c, sdk, "none")
				scriptResponseSequence(t, sdk, "compute_instances_list", "[]\n", "[]\n")
				scriptResponseSequence(t, sdk, "compute_disks_list", "[]\n", "[]\n")
			}
			base, calls := r.base, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if calls > 4 {
					t.Fatal("inventory replay")
				}
				collection, projection := "instances", googleInstanceInventoryProjection
				if calls%2 == 0 {
					collection, projection = "disks", googleDiskInventoryProjection
				}
				if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/aggregated/"+collection || req.Header.Get("X-Goog-User-Project") != "example-project" || req.URL.Query().Get("fields") != projection || req.URL.Query().Get("maxResults") != "500" || req.URL.Query().Get("includeAllScopes") != "true" || len(req.URL.Query()) != 3 {
					t.Fatal("inventory order/scope changed")
				}
				body, status := `{}`, 200
				switch tc.name {
				case "VM replacement":
					body = instanceInventoryPage(instanceInventoryItem("4999", disks.Instance.Name), "")
				case "VM denied":
					status = 403
				case "VM partial":
					body = `{"warning":{"code":"PARTIAL_SUCCESS"}}`
				case "boot retained":
					if calls == 2 {
						body = diskInventoryPage(diskInventoryItem(disks.Boot.ID, disks.Boot.Name), "")
					}
				case "data retained":
					if calls == 2 {
						body = diskInventoryPage(diskInventoryItem(disks.Data.ID, disks.Data.Name), "")
					}
				case "data replacement":
					if calls == 2 {
						body = diskInventoryPage(diskInventoryItem("5999", disks.Data.Name), "")
					}
				case "disk denied":
					if calls == 2 {
						status = 403
					}
				case "disk partial":
					if calls == 2 {
						body = `{"unreachables":["us-central1-a"]}`
					}
				case "second VM replacement":
					if calls == 3 {
						body = instanceInventoryPage(instanceInventoryItem("4999", disks.Instance.Name), "")
					}
				case "second disk replacement":
					if calls == 4 {
						body = diskInventoryPage(diskInventoryItem("5999", disks.Data.Name), "")
					}
				case "late denied":
					if calls == 4 {
						status = 403
					}
				case "cancel VM":
					cancel()
				case "cancel disk":
					if calls == 2 {
						cancel()
					}
				case "expired":
					if calls == 2 {
						at = until
					}
				case "backward":
					if calls == 2 {
						at = received
					}
				case "other zone":
					if calls%2 == 1 {
						body = instanceInventoryPage(instanceInventoryItem("4999", disks.Instance.Name), "")
					} else {
						body = diskInventoryPage(diskInventoryItem("5998", disks.Boot.Name)+","+diskInventoryItem("5999", disks.Data.Name), "")
					}
					body = strings.ReplaceAll(body, "us-central1-a", "us-east1-b")
				}
				if status != 200 {
					body = `{"error":{"message":"SYNTHETIC_SECRET"}}`
				}
				return inheritedRoleHTTPResponse(req, body, status), nil
			})
			got, err := c.observeOriginalInstanceDisksDeleted(ctx, deletion, creation, vm, disks, project, until, interval)
			if tc.success {
				if err != nil || !got.observedAt.Equal(at) {
					t.Fatal("complete cleanup evidence rejected", err)
				}
			} else if err == nil || !got.observedAt.IsZero() || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("unsafe completion", err)
			}
			if calls != tc.calls {
				t.Fatal("reused, retried or premature read", calls, tc.calls)
			}
			for i, raw := range [][]byte{got.vmInventory[0], got.inventory[0], got.vmInventory[1], got.inventory[1]} {
				want := tc.retained&(1<<i) != 0
				if (len(raw) != 0) != want {
					t.Fatal("partial evidence lost or overclaimed", i)
				}
				if want && tc.name != "other zone" && string(raw) != "[]\n" {
					t.Fatal("canonical absence bytes changed", i)
				}
			}
			log := strings.Join(providerCommandLog(t, sdk), "\n")
			if tc.name == "legacy" {
				if strings.Count(log, "instances list") != 2 || strings.Count(log, "disks list") != 2 {
					t.Fatal("legacy freshness")
				}
			} else if strings.Contains(log, "instances list") || strings.Contains(log, "disks list") {
				t.Fatal("legacy fallback")
			}
			if strings.Contains(log, " create ") || strings.Contains(log, " delete ") || strings.Contains(log, " insert ") {
				t.Fatal("readback mutation")
			}
		})
	}
}
