// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func subnetDeletionReadbackFixture(t *testing.T) (subnetSubmission, subnetDeletionSubmission, []byte, time.Time) {
	t.Helper()
	createdTarget, createdRaw, start, end := subnetSubmissionFixture(t, "DONE")
	creation, err := parseSubnetSubmission(createdRaw, createdTarget, start, end)
	if err != nil {
		t.Fatal("creation fixture", err)
	}
	deletionTarget, deletionRaw, dispatched, received := subnetDeletionFixture(t)
	deletionTarget.SubnetID = creation.subnetID
	deletionRaw = bytes.ReplaceAll(deletionRaw, []byte("4001"), []byte(creation.subnetID))
	deletionRaw = bytes.ReplaceAll(deletionRaw, []byte("operation-example"), []byte("operation-delete-example"))
	deletion, err := parseSubnetDeletionSubmission(deletionRaw, deletionTarget, dispatched, received)
	if err != nil {
		t.Fatal("deletion fixture", err)
	}
	return creation, deletion, deletionRaw, received
}

func TestNumericSubnetDeletionReadbackNeedsOriginalAndTwoCompleteInventories(t *testing.T) {
	for _, fault := range []string{"absent", "replacement", "provider denied", "wrong creation", "changed operation", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			creation, deletion, completed, received := subnetDeletionReadbackFixture(t)
			client, sdk := testReadClient(t, "valid", 30*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0o700); err != nil {
				t.Fatal(err)
			}
			client.clock = func() time.Time { return received.Add(3 * time.Second) }
			if fault == "changed operation" {
				completed = bytes.Replace(completed, []byte(`"id":"3001"`), []byte(`"id":"3002"`), 1)
			}
			scriptResponse(t, sdk, "compute_operations_describe_operation-delete-example", string(completed), 0)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			original := creation
			regionURL := "https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1"
			replacement := `[{"id":"2002","name":"ctrldb-example-subnet","region":"` + regionURL + `"}]`
			switch fault {
			case "absent", "changed operation":
				scriptResponse(t, sdk, "compute_networks_subnets_list", `[]`, 0)
			case "replacement":
				scriptResponseSequence(t, sdk, "compute_networks_subnets_list", `[]`, replacement)
			case "provider denied":
				scriptResponse(t, sdk, "compute_networks_subnets_list", "SYNTHETIC_SECRET", 1)
			case "wrong creation":
				original.subnetID = "2002"
			case "canceled":
				cancel()
			}
			readback, err := client.observeOriginalSubnetDeletion(ctx, deletion, original, "123456789", received.Add(20*time.Second), time.Millisecond)
			if fault == "absent" {
				if err != nil || len(readback.operation) == 0 || len(readback.inventory[0]) == 0 ||
					len(readback.inventory[1]) == 0 || readback.observedAt.IsZero() {
					t.Fatal("two complete subnet absence inventories not retained", err)
				}
			} else if err == nil || strings.Contains(err.Error(), "SYNTHETIC_SECRET") || !readback.observedAt.IsZero() {
				t.Fatal("ambiguous subnet deletion accepted or leaked provider output", fault, err)
			}
			if fault == "replacement" && (len(readback.operation) == 0 || len(readback.inventory[0]) == 0 || len(readback.inventory[1]) != 0) {
				t.Fatal("partial absence evidence lost or overclaimed")
			}
			for _, call := range commandLog(t, sdk) {
				if strings.Contains(call, "networks subnets list") && (strings.Contains(call, "--regions=") ||
					strings.Contains(call, "--filter=") || !strings.Contains(call, "--format=json(id,name,region)")) {
					t.Fatal("subnet inventory scope changed", call)
				}
				if strings.Contains(call, " subnets delete ") || strings.Contains(call, " subnets create ") {
					t.Fatal("readback mutated provider", call)
				}
			}
		})
	}
}

func TestNumericSubnetAbsenceRejectsPartialAndReplacementInventories(t *testing.T) {
	target := subnetDeleteIDFixture()
	region := "https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1"
	other := "https://www.googleapis.com/compute/v1/projects/example-project/regions/us-east1"
	for name, raw := range map[string]string{
		"original id":           `[{"id":"4001","name":"other-subnet","region":"` + other + `"}]`,
		"same-name replacement": `[{"id":"4002","name":"ctrldb-example-subnet","region":"` + region + `"}]`,
		"missing region":        `[{"id":"4002","name":"other-subnet"}]`,
		"foreign project":       `[{"id":"4002","name":"other-subnet","region":"https://www.googleapis.com/compute/v1/projects/foreign-project/regions/us-central1"}]`,
		"duplicate id":          `[{"id":"4002","name":"one","region":"` + region + `"},{"id":"4002","name":"two","region":"` + other + `"}]`,
		"duplicate scoped name": `[{"id":"4002","name":"other-subnet","region":"` + region + `"},{"id":"4003","name":"other-subnet","region":"` + region + `"}]`,
		"unknown field":         `[{"id":"4002","name":"other-subnet","region":"` + region + `","secret":"synthetic"}]`,
		"null":                  `null`,
	} {
		t.Run(name, func(t *testing.T) {
			if absentFromCompleteSubnetInventory([]byte(raw), target) {
				t.Fatal("incomplete or replacement inventory accepted")
			}
		})
	}
	if !absentFromCompleteSubnetInventory([]byte(`[]`), target) ||
		!absentFromCompleteSubnetInventory([]byte(`[{"id":"4002","name":"ctrldb-example-subnet","region":"`+other+`"}]`), target) {
		t.Fatal("complete absence or independent same-name subnet in another region refused")
	}
}

func TestClaimedSubnetDeletionAlsoProvesRecordedRouteAbsence(t *testing.T) {
	for _, fault := range []string{"absent", "route replacement", "route read denied", "invalid route proof"} {
		t.Run(fault, func(t *testing.T) {
			_, deletion, completed, received := subnetDeletionReadbackFixture(t)
			client, sdk := testReadClient(t, "valid", 30*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0o700); err != nil {
				t.Fatal(err)
			}
			client.clock = func() time.Time { return received.Add(3 * time.Second) }
			scriptResponse(t, sdk, "compute_operations_describe_operation-delete-example", string(completed), 0)
			scriptResponse(t, sdk, "compute_networks_subnets_list", `[]`, 0)
			route := NetworkRouteEvidence{IncarnationID: "7001", Name: "default-route-example",
				ProviderID: "https://www.googleapis.com/compute/v1/projects/example-project/global/routes/default-route-example", CreationTime: received.Add(-time.Minute)}
			switch fault {
			case "absent", "invalid route proof":
				scriptResponse(t, sdk, "compute_routes_list", `[]`, 0)
			case "route replacement":
				scriptResponseSequence(t, sdk, "compute_routes_list", `[]`, `[{"id":"7002","name":"default-route-example"}]`)
			case "route read denied":
				scriptResponse(t, sdk, "compute_routes_list", "SYNTHETIC_SECRET", 1)
			}
			if fault == "invalid route proof" {
				route.ProviderID = "https://www.googleapis.com/compute/v1/projects/foreign-project/global/routes/default-route-example"
			}
			proof, err := client.observeNumericSubnetDeletion(context.Background(), deletion, "123456789", &route,
				received.Add(20*time.Second), time.Millisecond)
			if fault == "absent" {
				if err != nil || len(proof.operation) == 0 || len(proof.inventory[0]) == 0 ||
					len(proof.routeInventory[0]) == 0 || len(proof.routeInventory[1]) == 0 || proof.observedAt.IsZero() {
					t.Fatal("recorded route absence not proven twice", err)
				}
			} else if err == nil || strings.Contains(err.Error(), "SYNTHETIC_SECRET") || !proof.observedAt.IsZero() {
				t.Fatal("uncertain route deletion accepted or leaked provider output", fault, err)
			}
			if fault == "route replacement" && (len(proof.routeInventory[0]) == 0 || len(proof.routeInventory[1]) != 0) {
				t.Fatal("partial route proof lost or overclaimed")
			}
		})
	}
}
