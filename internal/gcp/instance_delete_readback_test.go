// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCompleteInstanceInventoryRejectsReplacementAndMalformedPages(t *testing.T) {
	project, zone, id, name := "example-project", "us-central1-a", "4001", "ctrldb-example-vm"
	zoneURL := "https://www.googleapis.com/compute/v1/projects/" + project + "/zones/" + zone
	otherZoneURL := "https://www.googleapis.com/compute/v1/projects/" + project + "/zones/us-central1-b"
	if !absentFromCompleteInstanceInventory([]byte(`[]`), project, zone, id, name) ||
		!absentFromCompleteInstanceInventory([]byte(`[ {"id":"4002","name":"other-vm","zone":"`+zoneURL+`"} ]`), project, zone, id, name) ||
		!absentFromCompleteInstanceInventory([]byte(`[ {"id":"4002","name":"`+name+`","zone":"`+otherZoneURL+`"} ]`), project, zone, id, name) {
		t.Fatal("complete unrelated inventory refused")
	}
	for label, raw := range map[string]string{
		"original ID":     `[ {"id":"4001","name":"other-vm","zone":"` + zoneURL + `"} ]`,
		"replacement":     `[ {"id":"4002","name":"` + name + `","zone":"` + zoneURL + `"} ]`,
		"foreign project": `[ {"id":"4002","name":"other-vm","zone":"https://www.googleapis.com/compute/v1/projects/foreign-project/zones/us-central1-b"} ]`,
		"missing ID":      `[ {"name":"other-vm","zone":"` + zoneURL + `"} ]`,
		"duplicate ID":    `[ {"id":"4002","name":"first-vm","zone":"` + zoneURL + `"},{"id":"4002","name":"second-vm","zone":"` + zoneURL + `"} ]`,
		"unknown":         `[ {"id":"4002","name":"other-vm","zone":"` + zoneURL + `","secret":"synthetic"} ]`,
		"null":            `[ {"id":null,"name":"other-vm","zone":"` + zoneURL + `"} ]`,
		"trailing":        `[] {}`,
		"empty":           "",
	} {
		t.Run(label, func(t *testing.T) {
			if absentFromCompleteInstanceInventory([]byte(raw), project, zone, id, name) {
				t.Fatal("ambiguous VM inventory accepted")
			}
		})
	}
}

func TestNumericInstanceDeleteReadbackNeedsTwoCompleteAbsenceInventories(t *testing.T) {
	creation, _, _, _, _ := instanceReadbackFixture(t)
	deletion, _, completed, received := instancePendingDeleteFixture(t)
	if creation.instanceID != deletion.target.InstanceID {
		t.Fatal("fixture VM IDs differ")
	}
	for _, fault := range []string{"absent", "replacement", "provider denied", "wrong creation", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			client, sdk := testReadClient(t, "valid", 30*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0o700); err != nil {
				t.Fatal(err)
			}
			client.clock = func() time.Time { return received.Add(3 * time.Second) }
			scriptResponse(t, sdk, "compute_operations_describe_operation-example", string(completed), 0)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			original := creation
			zoneURL := "https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a"
			replacement, err := json.Marshal([]instanceAbsenceWire{{ID: "4002", Name: creation.instanceName, Zone: zoneURL}})
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "absent":
				scriptResponse(t, sdk, "compute_instances_list", `[]`, 0)
			case "replacement":
				scriptResponseSequence(t, sdk, "compute_instances_list", `[]`, string(replacement))
			case "provider denied":
				scriptResponse(t, sdk, "compute_instances_list", "SYNTHETIC_SECRET", 1)
			case "wrong creation":
				original.instanceID = "4002"
			case "canceled":
				cancel()
			}
			readback, err := client.observeOriginalInstanceDeletion(ctx, deletion, original, "123456789", received.Add(20*time.Second), time.Millisecond)
			if fault == "absent" {
				if err != nil || len(readback.operation) == 0 || len(readback.inventory[0]) == 0 || len(readback.inventory[1]) == 0 || readback.observedAt.IsZero() {
					t.Fatal("two complete VM absence inventories not retained", err)
				}
			} else if err == nil || strings.Contains(err.Error(), "SYNTHETIC_SECRET") || !readback.observedAt.IsZero() {
				t.Fatal("ambiguous VM deletion accepted or leaked provider output", fault, err)
			}
			if fault == "replacement" && (len(readback.operation) == 0 || len(readback.inventory[0]) == 0 || len(readback.inventory[1]) != 0) {
				t.Fatal("partial absence evidence was lost or overclaimed")
			}
			for _, call := range commandLog(t, sdk) {
				if strings.Contains(call, " instances list ") && (strings.Contains(call, "--zones=") || !strings.Contains(call, "--format=json(id,name,zone)")) {
					t.Fatal("VM inventory scope changed", call)
				}
				if strings.Contains(call, " instances delete ") || strings.Contains(call, " instances create ") {
					t.Fatal("readback mutated provider", call)
				}
			}
		})
	}
}
