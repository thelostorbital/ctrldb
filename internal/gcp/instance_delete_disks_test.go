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

func instanceDiskDeletionFixture(t *testing.T) (instanceSubmission, instanceDeletionSubmission, instanceDeletionReadback, HostDiskTarget, time.Time) {
	t.Helper()
	creation, _, _, _, _ := instanceReadbackFixture(t)
	deletion, _, completed, received := instancePendingDeleteFixture(t)
	var body instanceExpectedBody
	if json.Unmarshal(creation.target.Body, &body) != nil || len(body.Disks) != 2 {
		t.Fatal("reviewed VM disks")
	}
	diskName := func(source string) string {
		return source[strings.LastIndex(source, "/")+1:]
	}
	disks := HostDiskTarget{
		Account: creation.target.Account, Project: creation.target.Project, Zone: creation.target.Zone,
		Instance: ComputeIdentity{Name: creation.instanceName, ID: creation.instanceID, CreatedAt: creation.receivedAt},
		Boot:     HostDiskIdentity{ComputeIdentity: ComputeIdentity{Name: diskName(body.Disks[0].Source), ID: "5001", CreatedAt: creation.receivedAt}, Device: body.Disks[0].DeviceName},
		Data:     HostDiskIdentity{ComputeIdentity: ComputeIdentity{Name: diskName(body.Disks[1].Source), ID: "5002", CreatedAt: creation.receivedAt}, Device: body.Disks[1].DeviceName},
	}
	vm := instanceDeletionReadback{operation: completed, inventory: [2][]byte{[]byte(`[]`), []byte(`[]`)}, observedAt: received.Add(2 * time.Second)}
	return creation, deletion, vm, disks, received
}

func TestOriginalInstanceDiskCleanupNeedsTwoCompleteInventories(t *testing.T) {
	for _, fault := range []string{"absent", "boot retained", "data replacement", "second pass replacement", "second pass VM replacement", "provider denied", "wrong attachment", "later disk incarnation", "wrong VM proof", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			creation, deletion, vm, disks, received := instanceDiskDeletionFixture(t)
			client, sdk := testReadClient(t, "valid", 30*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0o700); err != nil {
				t.Fatal(err)
			}
			client.clock = func() time.Time { return received.Add(3 * time.Second) }
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			zone := "https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a"
			boot := `[{"id":"5001","name":"` + disks.Boot.Name + `","zone":"` + zone + `"}]`
			replacement := `[{"id":"5999","name":"` + disks.Data.Name + `","zone":"` + zone + `"}]`
			vmReplacement := `[{"id":"4999","name":"` + disks.Instance.Name + `","zone":"` + zone + `"}]`
			scriptResponse(t, sdk, "compute_instances_list", `[]`, 0)
			switch fault {
			case "absent":
				scriptResponse(t, sdk, "compute_disks_list", `[]`, 0)
			case "boot retained":
				scriptResponse(t, sdk, "compute_disks_list", boot, 0)
			case "data replacement":
				scriptResponse(t, sdk, "compute_disks_list", replacement, 0)
			case "second pass replacement":
				scriptResponseSequence(t, sdk, "compute_disks_list", `[]`, replacement)
			case "second pass VM replacement":
				scriptResponseSequence(t, sdk, "compute_instances_list", `[]`, vmReplacement)
				scriptResponse(t, sdk, "compute_disks_list", `[]`, 0)
			case "provider denied":
				scriptResponse(t, sdk, "compute_disks_list", "SYNTHETIC_SECRET", 1)
			case "wrong attachment":
				disks.Data.Name = "other-disk"
			case "later disk incarnation":
				disks.Data.CreatedAt = disks.Instance.CreatedAt.Add(time.Second)
			case "wrong VM proof":
				vm.inventory[1] = []byte(`[ {"id":"4001","name":"` + creation.instanceName + `","zone":"` + zone + `"} ]`)
			case "canceled":
				cancel()
			}
			got, err := client.observeOriginalInstanceDisksDeleted(ctx, deletion, creation, vm, disks, "123456789", received.Add(20*time.Second), time.Millisecond)
			if fault == "absent" {
				if err != nil || len(got.vmInventory[0]) == 0 || len(got.vmInventory[1]) == 0 || len(got.inventory[0]) == 0 || len(got.inventory[1]) == 0 || got.observedAt.IsZero() {
					t.Fatal("two original disk absence inventories not retained", err)
				}
			} else if err == nil || strings.Contains(err.Error(), "SYNTHETIC_SECRET") || !got.observedAt.IsZero() {
				t.Fatal("ambiguous disk cleanup accepted or leaked provider output", fault, err)
			}
			if fault == "second pass replacement" && (len(got.inventory[0]) == 0 || len(got.inventory[1]) != 0) {
				t.Fatal("first clean inventory was lost or second overclaimed")
			}
			for _, call := range commandLog(t, sdk) {
				if strings.Contains(call, " instances list ") && (strings.Contains(call, "--filter") || strings.Contains(call, "--zones=") || !strings.Contains(call, "--format=json(id,name,zone)")) {
					t.Fatal("VM inventory scope changed", call)
				}
				if strings.Contains(call, " disks list ") && (strings.Contains(call, "--filter") || strings.Contains(call, "--zones=") || !strings.Contains(call, "--format=json(id,name,zone)")) {
					t.Fatal("disk inventory scope changed", call)
				}
				if strings.Contains(call, " delete ") || strings.Contains(call, " insert ") || strings.Contains(call, " create ") {
					t.Fatal("disk readback mutated provider", call)
				}
			}
		})
	}
}
