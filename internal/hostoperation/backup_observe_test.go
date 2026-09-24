// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"strings"
	"testing"
	"time"
)

func TestBackupStorageBindingRequiresOriginalInsert(t *testing.T) {
	input, _, _, _ := protectionInputFixture(t)
	desired, err := host.RenderProvisionedPBMStorage(input.configuration)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	claim := strings.Repeat("a", 64)
	permit := PBMStorageProtectionPermit{Request: PBMStorageProtectionRequest{ClaimSHA256: claim, ContainerID: strings.Repeat("b", 64), ManifestSHA256: desired.ManifestRevision(), ConfigurationSHA256: desired.SHA256()}, ProtectionSHA256: strings.Repeat("c", 64)}
	original := testStorageReceipt(permit, now)
	for _, fault := range []string{"none", "claim", "replaced configuration", "changed bytes", "changed epoch", "different manifest", "missing receipt", "old observation", "malformed receipt"} {
		t.Run(fault, func(t *testing.T) {
			receipt, observed := original, original.Observed
			switch fault {
			case "claim":
				receipt.ClaimSHA256 = strings.Repeat("d", 64)
			case "replaced configuration":
				observed.ConfigID = strings.Repeat("2", 24)
			case "changed bytes":
				observed.DocumentSHA256 = strings.Repeat("d", 64)
			case "changed epoch":
				observed.Epoch.Increment++
			case "different manifest":
				observed.ManifestSHA256 = strings.Repeat("d", 64)
			case "missing receipt":
				receipt = PBMStorageReceipt{}
			case "old observation":
				observed.ObservedAt = now.Add(-time.Second)
			case "malformed receipt":
				receipt.Observed.ConfigurationSHA256 = ""
			}
			if backupStorageMatches(receipt, observed, claim, desired) != (fault == "none") {
				t.Fatal("incorrect original storage binding", fault)
			}
		})
	}
}
func TestBackupObservationRefusesUninitializedHost(t *testing.T) {
	for _, state := range []*InitializedHost{nil, {}, {closed: true}} {
		observed, err := state.ObserveBackup(context.Background(), host.PBMStorageConfiguration{}, hostmongo.BackupIdentity{})
		if err != errInitialization || observed != (hostmongo.BackupSnapshot{}) {
			t.Fatal("uninitialized host inspected backup")
		}
	}
}
