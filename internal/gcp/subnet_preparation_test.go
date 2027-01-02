// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSubnetPreparationInventory(t *testing.T) {
	target := subnetInsertTargetFixture(t)
	item := `{"name":"other","region":"projects/example-project/regions/us-east1","selfLink":"https://www.googleapis.com/compute/v1/projects/example-project/regions/us-east1/subnetworks/other","ipCidrRange":"10.41.0.0/24","secondaryIpRanges":[{"ipCidrRange":"10.42.0.0/24"},{"ipCidrRange":"10.43.0.0/24"}]}`
	raw := "[" + item + "]"
	canonical, err := subnetPreparationInventory([]byte(raw), target)
	if err != nil {
		t.Fatal(err)
	}
	again, err := subnetPreparationInventory(canonical, target)
	if err != nil || !bytes.Equal(again, canonical) {
		t.Fatal("non-idempotent inventory", err)
	}
	withoutSecondary := strings.Replace(raw, `,"secondaryIpRanges":[{"ipCidrRange":"10.42.0.0/24"},{"ipCidrRange":"10.43.0.0/24"}]`, "", 1)
	canonical, err = subnetPreparationInventory([]byte(withoutSecondary), target)
	if err != nil {
		t.Fatal(err)
	}
	again, err = subnetPreparationInventory(canonical, target)
	if err != nil || !bytes.Equal(again, canonical) {
		t.Fatal("non-idempotent empty secondary ranges", err)
	}
	if _, err := subnetPreparationInventory([]byte("[]"), target); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"null", "{}", raw + "[]", "[" + item + "," + item + "]",
		strings.ReplaceAll(raw, "example-project", "foreign-project"),
		strings.Replace(raw, `"name":`, `"Name":`, 1),
		strings.Replace(raw, `"name":`, `"extra":true,"name":`, 1),
		strings.Replace(raw, `"name":`, `"name":"duplicate","name":`, 1),
		strings.Replace(raw, "10.41.0.0/24", "10.40.0.0/24", 1),
		strings.Replace(raw, "10.42.0.0/24", "10.40.0.0/24", 1),
		strings.Replace(raw, "10.43.0.0/24", "10.42.0.0/24", 1),
		strings.Replace(raw, "10.41.0.0/24", "10.41.0.1/24", 1),
		strings.Replace(raw, "10.41.0.0/24", "fd00::/64", 1),
		strings.ReplaceAll(strings.ReplaceAll(raw, "other", "ctrldb-example-subnet"), "us-east1", "us-central1"),
	} {
		if _, err := subnetPreparationInventory([]byte(bad), target); err == nil {
			t.Fatal("unsafe inventory accepted", bad)
		}
	}
}

func TestSubnetPreparationBracketsAndBinds(t *testing.T) {
	for _, fault := range []string{"none", "parent drift", "route drift", "inventory drift", "collision", "unknown permission", "provider failure", "expired", "clock reversal", "canceled", "invalid deadline", "invalid target", "project drift"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk := testReadClient(t, "valid", 30*time.Second)
			c.evidenceTTL = 30 * time.Second
			c.reuseIdentities()
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			s, _, _, parent := submittedSubnetFixture(t)
			_, prior, _ := subnetRouteDeltaFixture(t, true)
			routes := string(routeDeltaJSON(t, prior))
			afterParent, afterRoutes := parent, routes
			if fault == "parent drift" {
				afterParent = strings.Replace(parent, `"id":"2001"`, `"id":"2999"`, 1)
			}
			if fault == "route drift" {
				afterRoutes = strings.Replace(routes, `"id":"7002"`, `"id":"7999"`, 1)
			}
			scriptResponseSequence(t, sdk, "compute_networks_describe_2001", parent, parent, parent, afterParent, afterParent, afterParent)
			scriptResponseSequence(t, sdk, "compute_routes_list", routes, routes, afterRoutes, afterRoutes)
			inventory := `[]`
			changed := `[{"name":"other","region":"projects/example-project/regions/us-central1","selfLink":"https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1/subnetworks/other","ipCidrRange":"10.41.0.0/24"}]`
			afterInventory := inventory
			if fault == "inventory drift" {
				afterInventory = changed
			}
			if fault == "collision" {
				inventory = strings.ReplaceAll(changed, "other", "ctrldb-example-subnet")
			}
			scriptResponseSequence(t, sdk, "compute_networks_subnets_list", inventory, afterInventory)
			_, permission := subnetPermissionsFixture(t)
			if fault == "unknown permission" {
				permission = strings.ReplaceAll(permission, `"overall":"CAN_ACCESS"`, `"overall":"UNKNOWN_INFO"`)
				permission = strings.ReplaceAll(permission, "PAB_ACCESS_STATE_ALLOWED", "PAB_ACCESS_STATE_UNKNOWN_INFO")
			}
			python := filepath.Join(t.TempDir(), "python")
			program := "#!/bin/sh\nprintf '%s' '" + permission + "'\n"
			if fault == "provider failure" {
				program = "#!/bin/sh\nprintf SYNTHETIC_SECRET >&2\nexit 1\n"
			}
			if err := os.WriteFile(python, []byte(program), 0700); err != nil {
				t.Fatal(err)
			}
			info, _ := json.Marshal(map[string]any{"basic": map[string]string{"python_location": python, "python_version": "3.13.5 (main)", "version": "560.0.0"}, "installation": map[string]string{"sdk_root": filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable))}})
			scriptResponse(t, sdk, "info", string(info), 0)
			if fault == "project drift" {
				scriptResponseSequence(t, sdk, "projects_describe_example-project", `{"projectId":"example-project","projectNumber":"123456789","lifecycleState":"ACTIVE"}`, `{"projectId":"example-project","projectNumber":"123456789","lifecycleState":"ACTIVE"}`, `{"projectId":"example-project","projectNumber":"987654321","lifecycleState":"ACTIVE"}`)
			}
			if fault == "expired" || fault == "clock reversal" {
				count := 0
				c.clock = func() time.Time {
					count++
					if count > 15 {
						if fault == "expired" {
							return fixedClock().Add(time.Hour)
						}
						return fixedClock().Add(-time.Second)
					}
					return fixedClock()
				}
			}
			until := fixedClock().Add(20 * time.Second)
			if fault == "invalid deadline" {
				until = fixedClock().Add(time.Hour)
			}
			if fault == "invalid target" {
				s.target.NetworkID = "named-parent"
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			got, err := c.observeSubnetPreparation(ctx, s.target, until)
			if fault == "none" {
				if err != nil || !got.validFor(s.target, fixedClock()) || !got.baseline.validUntil.Equal(until) {
					t.Fatal("missing preparation", err)
				}
				if got.validFor(s.target, until) || got.validFor(s.target, fixedClock().Add(-time.Second)) {
					t.Fatal("invalid time accepted")
				}
				changed := s.target
				changed.RequestID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
				if got.validFor(changed, fixedClock()) {
					t.Fatal("cross-request evidence")
				}
				changed = s.target
				changed.NetworkID = "2999"
				if got.validFor(changed, fixedClock()) {
					t.Fatal("cross-parent evidence")
				}
			} else if err == nil || len(got.inventory) > 0 || !got.baseline.observedAt.IsZero() || got.permissions.granted() {
				t.Fatal("partial preparation admitted", err)
			}
			if err != nil && strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("diagnostic leaked")
			}
			calls := commandLog(t, sdk)
			if (fault == "canceled" || fault == "invalid deadline" || fault == "invalid target") && len(calls) > 0 {
				t.Fatal("invalid input dispatched")
			}
			inventories, parents := 0, 0
			for _, call := range calls {
				if strings.Contains(call, "networks subnets list") {
					inventories++
					if strings.Contains(call, "--filter") || strings.Contains(call, "--limit") || strings.Contains(call, "--regions") {
						t.Fatal("incomplete inventory")
					}
				}
				if strings.Contains(call, "networks describe") {
					parents++
				}
				if strings.Contains(call, " create ") || strings.Contains(call, " delete ") {
					t.Fatal("mutation")
				}
			}
			if fault == "none" && (inventories != 2 || parents != 6) {
				t.Fatal("missing brackets", inventories, parents)
			}
		})
	}
}
