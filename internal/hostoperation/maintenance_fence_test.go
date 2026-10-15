// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"os"
	"testing"
)

func TestMaintenanceFenceRejectsEveryPendingOrUnrecognizedRecord(t *testing.T) {
	for _, fault := range []string{"absent", "empty", "intent", "completion", "unknown", "partial", "symlink", "writable", "foreign root"} {
		t.Run(fault, func(t *testing.T) {
			root, _ := bootFilesFixture(t)
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			if fault != "absent" {
				must(root.Mkdir(maintenanceDirectory, 0700))
			}
			switch fault {
			case "intent":
				must(root.WriteFile("maintenance/operation.intent.json", []byte("{}"), 0600))
			case "completion":
				must(root.WriteFile("maintenance/operation.complete.json", []byte("{}"), 0600))
			case "unknown":
				must(root.WriteFile("maintenance/unknown", []byte("x"), 0600))
			case "partial":
				must(root.WriteFile("maintenance/partial", nil, 0600))
			case "symlink":
				must(root.Rename(maintenanceDirectory, "maintenance.saved"))
				must(root.Symlink("maintenance.saved", maintenanceDirectory))
			case "writable":
				must(root.Chmod(maintenanceDirectory, 0777))
			case "foreign root":
				must(os.Rename(root.Name(), root.Name()+".saved"))
				must(os.Mkdir(root.Name(), 0700))
				t.Cleanup(func() { _ = os.Remove(root.Name()); _ = os.Rename(root.Name()+".saved", root.Name()) })
			case "directory replaced":
				must(root.Rename(maintenanceDirectory, "maintenance.saved"))
				must(root.Mkdir(maintenanceDirectory, 0700))
				must(root.WriteFile("maintenance.saved/intent", []byte("x"), 0600))
			}
			want := fault == "absent" || fault == "empty"
			if got := noMaintenanceFence(root); got != want {
				t.Fatalf("noMaintenanceFence = %v, want %v", got, want)
			}
		})
	}
}
