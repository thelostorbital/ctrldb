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
func TestRestoreStorageBindingAllowsOnlyAdvancedEpoch(t *testing.T) {
	input, _, _, _ := protectionInputFixture(t)
	desired, err := host.RenderProvisionedPBMStorage(input.configuration)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	claim := strings.Repeat("a", 64)
	permit := PBMStorageProtectionPermit{Request: PBMStorageProtectionRequest{ClaimSHA256: claim, ContainerID: strings.Repeat("b", 64), ManifestSHA256: desired.ManifestRevision(), ConfigurationSHA256: desired.SHA256()}, ProtectionSHA256: strings.Repeat("c", 64)}
	original := testStorageReceipt(permit, now)
	for _, fault := range []string{"none", "resync epoch", "later second", "bytes without epoch", "earlier epoch", "replaced configuration", "different manifest", "claim", "old observation"} {
		t.Run(fault, func(t *testing.T) {
			receipt, observed := original, original.Observed
			switch fault {
			case "resync epoch":
				observed.Epoch.Increment++
				observed.DocumentSHA256 = strings.Repeat("d", 64)
			case "later second":
				observed.Epoch = hostmongo.Timestamp{Seconds: observed.Epoch.Seconds + 60}
				observed.DocumentSHA256 = strings.Repeat("d", 64)
			case "bytes without epoch":
				observed.DocumentSHA256 = strings.Repeat("d", 64)
			case "earlier epoch":
				observed.Epoch.Seconds--
				observed.DocumentSHA256 = strings.Repeat("d", 64)
			case "replaced configuration":
				observed.Epoch.Increment++
				observed.ConfigID = strings.Repeat("2", 24)
			case "different manifest":
				observed.Epoch.Increment++
				observed.ManifestSHA256 = strings.Repeat("d", 64)
			case "claim":
				observed.Epoch.Increment++
				receipt.ClaimSHA256 = strings.Repeat("d", 64)
			case "old observation":
				observed.Epoch.Increment++
				observed.ObservedAt = now.Add(-time.Second)
			}
			allowed := fault == "none" || fault == "resync epoch" || fault == "later second"
			if restoreStorageMatches(receipt, observed, claim, desired) != allowed {
				t.Fatal("incorrect restore storage binding", fault)
			}
			if fault != "none" && backupStorageMatches(receipt, observed, claim, desired) {
				t.Fatal("ordinary binding accepted a changed configuration", fault)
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

func TestBackupObservationRequiresOriginalDispatchRecord(t *testing.T) {
	input, _, _, _ := protectionInputFixture(t)
	desired, err := host.RenderProvisionedPBMStorage(input.configuration)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"valid", "uncertain", "wrong backup", "different configuration", "no dispatch", "replaced record", "replaced claim", "missing"} {
		t.Run(fault, func(t *testing.T) {
			root, request, key, now := fixture(t)
			claim := acquire(t, root, request, key, now)
			s := &InitializedHost{claim: claim, pbm: &StartedPBM{authority: &pbmServiceAuthority{job: &engineJob{}}}}
			receipt := testBackupReceipt(PBMBackupPermit{Request: PBMStorageProtectionRequest{ConfigurationSHA256: desired.SHA256()}, ObservedAt: now})
			if fault == "uncertain" {
				receipt.Acknowledged = false
				receipt.ReadbackVerified = false
			}
			if fault == "no dispatch" {
				receipt.Dispatched = false
			}
			record := backupDispatchRecord{"HostPBMBackupDispatchV1", claim.Digest(), receipt}
			e, err := pbmWrite(claim, "pbm.backup.result.json", record)
			if err != nil {
				t.Fatal(err)
			}
			s.pbm.authority.backupEvidence = e
			want := receipt.Intent.Backup
			if fault == "wrong backup" {
				want.Name = "foreign"
			}
			if fault == "missing" {
				s.pbm.authority.backupEvidence = jobEvidence{}
			}
			config := desired
			if fault == "different configuration" {
				config = host.PBMStorageConfiguration{}
			}
			name := "pbm.backup.result.json"
			if fault == "replaced claim" {
				name = claimName
			}
			if fault == "replaced record" || fault == "replaced claim" {
				raw, err := root.ReadFile(name)
				if err != nil {
					t.Fatal(err)
				}
				if err = root.Rename(name, name+".original"); err != nil {
					t.Fatal(err)
				}
				if err = root.WriteFile(name, raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if (s.backupDispatched(context.Background(), config, want) == nil) != (fault == "valid" || fault == "uncertain") {
				t.Fatal("dispatch custody decision", fault)
			}
		})
	}
}

func TestPITRBridgeRefusesUninitializedHost(t *testing.T) {
	for _, s := range []*InitializedHost{nil, {}} {
		if _, err := s.ObservePITRBridge(context.Background(), host.PBMStorageConfiguration{}, hostmongo.BackupIdentity{}); err == nil {
			t.Fatal("uninitialized PITR observer accepted")
		}
	}
}

func TestPITRWindowRefusesUninitializedHost(t *testing.T) {
	for _, s := range []*InitializedHost{nil, {}} {
		if _, err := s.ObservePITRWindow(context.Background(), host.PBMStorageConfiguration{}, hostmongo.BackupIdentity{}); err == nil {
			t.Fatal("uninitialized window observer accepted")
		}
	}
}
