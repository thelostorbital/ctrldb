// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

func environmentRecoveryFixture(t *testing.T) (time.Time, hostmongo.BackupSnapshot, uint32) {
	t.Helper()
	restorePollInterval, resyncLimit = time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { restorePollInterval, resyncLimit = 5*time.Second, 10*time.Minute })
	now := time.Now().UTC().Truncate(time.Second)
	name := "ctrldb-" + bson.NewObjectID().Hex()
	return now, hostmongo.BackupSnapshot{Name: name, LastWrite: hostmongo.Timestamp{Seconds: uint32(now.Add(-time.Hour).Unix()), Increment: 1}}, uint32(now.Add(-2 * time.Minute).Unix())
}

func TestRecoveryCataloguesThenRestoresOnce(t *testing.T) {
	now, backup, oplog := environmentRecoveryFixture(t)
	clock := func() time.Time { return now }
	for _, test := range []struct {
		name  string
		oplog uint32
		fault string
	}{{"to the last copied oplog", oplog, "pitr"}, {"to the backup itself", 0, ""}} {
		t.Run(test.name, func(t *testing.T) {
			reader := &fakeRestoreReader{now: now, backup: backup, fault: test.fault}
			catalog, _ := restorePermitFixture(t, "recover-catalog", now, backup.Name, test.oplog)
			a := restoreAuthorityFixture(catalog, false, "")
			paused := 0
			pause := func(context.Context) error {
				if len(reader.dispatched) != 0 {
					t.Fatal("PITR was still on when the catalogue was rebuilt")
				}
				paused++
				return nil
			}
			got, err := catalogueRecovery(t.Context(), a, reader, pause)
			if err != nil || paused != 1 || !got.Verified || (got.Window == nil) != (test.oplog == 0) || got.Backup.Name != backup.Name || len(reader.dispatched) != 1 || reader.dispatched[0].Kind != "resync" {
				t.Fatal("catalogue", err, paused, got)
			}
			raw, _ := json.Marshal(got)
			if catalog.ValidateRestoreReceipt(raw, true) != nil {
				t.Fatal("controller refused a verified catalogue")
			}
			data, _ := restorePermitFixture(t, "recover-data", now, backup.Name, test.oplog)
			restored, err := restoreRecovery(t.Context(), restoreAuthorityFixture(data, false, ""), reader, clock)
			if err != nil || !restored.Verified || len(reader.dispatched) != 2 || reader.dispatched[1].Kind != "restore" || reader.dispatched[1].OplogSeconds != test.oplog {
				t.Fatal("restore", err, reader.dispatched, restored)
			}
			raw, _ = json.Marshal(restored)
			if data.ValidateRestoreReceipt(raw, true) != nil || catalog.ValidateRestoreReceipt(raw, true) == nil {
				t.Fatal("restore receipt binding")
			}
			other := uint32(0)
			if test.oplog == 0 {
				other = oplog
			}
			mismatched, _ := restorePermitFixture(t, "recover-data", now, backup.Name, other)
			if mismatched.ValidateRestoreReceipt(raw, true) == nil {
				t.Fatal("receipt accepted for another recovery second")
			}
		})
	}
}

func TestRecoveryReportsAnOldCanaryButNeverALaterOne(t *testing.T) {
	now, backup, oplog := environmentRecoveryFixture(t)
	for fault, want := range map[string]bool{"canary too old": true, "pitr after": false, "no canary": false, "restore error": false, "short window": false} {
		permit, _ := restorePermitFixture(t, "recover-data", now, backup.Name, oplog)
		reader := &fakeRestoreReader{now: now, backup: backup, fault: fault}
		got, err := restoreRecovery(t.Context(), restoreAuthorityFixture(permit, false, ""), reader, func() time.Time { return now })
		if (err == nil) != want || got.Verified != want {
			t.Fatal(fault, err, got.Verified)
		}
	}
}

func TestRecoveryStopsBeforeTheCatalogueWithoutPauseOrCustody(t *testing.T) {
	now, backup, oplog := environmentRecoveryFixture(t)
	for _, fault := range []string{"pause refused", "custody lost", "catalogue never synced", "short window"} {
		permit, _ := restorePermitFixture(t, "recover-catalog", now, backup.Name, oplog)
		reader := &fakeRestoreReader{now: now, backup: backup, fault: fault}
		got, err := catalogueRecovery(t.Context(), restoreAuthorityFixture(permit, false, fault), reader, func(context.Context) error {
			if fault == "pause refused" {
				return errors.New("refused")
			}
			return nil
		})
		raw, _ := json.Marshal(got)
		if err == nil || got.Verified || permit.ValidateRestoreReceipt(raw, true) == nil || permit.ValidateRestoreReceipt(raw, false) != nil {
			t.Fatal(fault, err, got)
		}
		if fault == "pause refused" && len(reader.dispatched) != 0 {
			t.Fatal("catalogue rebuilt while PITR was on")
		}
	}
}

func TestRecoveryPermitsFollowTheCatalogue(t *testing.T) {
	now, backup, oplog := environmentRecoveryFixture(t)
	catalog := RestoreRehearsalReceipt{Kind: "recover-catalog", Backup: backup, Window: &hostmongo.PITRWindow{Backup: backup, End: hostmongo.Timestamp{Seconds: oplog + 30}}, Verified: true}
	first, _ := restorePermitFixture(t, "recover-catalog", now, backup.Name, oplog)
	request := first.permit.Request
	if !ValidRecoveryPermit(first, "recover-catalog", request, "new.example.internal", nil) || ValidRecoveryPermit(first, "recover-catalog", request, "new.example.internal", &catalog) {
		t.Fatal("the catalogue step runs exactly once, first")
	}
	if ValidRecoveryPermit(first, "recover-catalog", request, "source.example.internal", nil) {
		t.Fatal("a server recovered from itself")
	}
	for _, kind := range []string{"recover-data", "recover-accounts"} {
		permit, _ := restorePermitFixture(t, kind, now, backup.Name, oplog)
		if !ValidRecoveryPermit(permit, kind, request, "new.example.internal", &catalog) || ValidRecoveryPermit(permit, kind, request, "new.example.internal", nil) || ValidRecoveryPermit(permit, "recover-catalog", request, "new.example.internal", nil) {
			t.Fatal(kind, "order")
		}
		later, _ := restorePermitFixture(t, kind, now, backup.Name, oplog+60)
		other, _ := restorePermitFixture(t, kind, now, "ctrldb-"+bson.NewObjectID().Hex(), oplog)
		base, _ := restorePermitFixture(t, kind, now, backup.Name, 0)
		foreign := request
		foreign.ContainerID = strings.Repeat("e", 64)
		if ValidRecoveryPermit(later, kind, request, "new.example.internal", &catalog) || ValidRecoveryPermit(other, kind, request, "new.example.internal", &catalog) || ValidRecoveryPermit(base, kind, request, "new.example.internal", &catalog) || ValidRecoveryPermit(permit, kind, foreign, "new.example.internal", &catalog) {
			t.Fatal(kind, "accepted something the catalogue does not hold")
		}
	}
	if !slices.Equal(RecoveryKinds(), []string{"escrow", "storage", "recover-catalog", "recover-data", "recover-accounts", "access", "backup"}) {
		t.Fatal(RecoveryKinds())
	}
}

func TestRecoveryHostRefusesCommandsOutOfOrder(t *testing.T) {
	now, backup, oplog := environmentRecoveryFixture(t)
	permit := func(kind string) *SignedRestoreRehearsal {
		p, _ := restorePermitFixture(t, kind, now, backup.Name, oplog)
		return p
	}
	ready := func() *InitializedHost {
		return &InitializedHost{escrowComplete: true, recovery: &StagedInputs{}}
	}
	for name, change := range map[string]func(*InitializedHost) *SignedRestoreRehearsal{
		"restore before the catalogue": func(*InitializedHost) *SignedRestoreRehearsal { return permit("recover-data") },
		"accounts before the restore": func(s *InitializedHost) *SignedRestoreRehearsal {
			s.recoveryStep = 1
			return permit("recover-accounts")
		},
		"a second catalogue": func(s *InitializedHost) *SignedRestoreRehearsal { s.recoveryStep = 1; return permit("recover-catalog") },
		"after a failed command": func(s *InitializedHost) *SignedRestoreRehearsal {
			s.recoveryStep = -1
			return permit("recover-catalog")
		},
		"after application users exist": func(s *InitializedHost) *SignedRestoreRehearsal {
			s.accessAttempted = true
			return permit("recover-catalog")
		},
		"before the recovery secrets": func(s *InitializedHost) *SignedRestoreRehearsal {
			s.escrowComplete = false
			return permit("recover-catalog")
		},
		"a rehearsal command": func(*InitializedHost) *SignedRestoreRehearsal { return permit("restore-pitr") },
		"another backup than the catalogue named": func(s *InitializedHost) *SignedRestoreRehearsal {
			p := permit("recover-data")
			first := p.permit
			first.BackupName = "ctrldb-" + bson.NewObjectID().Hex()
			s.recoveryStep, s.recoveryPermit = 1, &first
			return p
		},
	} {
		s := ready()
		signed := change(s)
		step := s.recoveryStep
		if _, err := s.RecoverStep(t.Context(), host.PBMStorageConfiguration{}, signed); err == nil || s.recoveryStep != step || s.recovered() {
			t.Fatal(name, "accepted")
		}
	}
}

func TestRecoveryAccountsReceiptBindsTheNewStorageState(t *testing.T) {
	now, backup, oplog := environmentRecoveryFixture(t)
	desired := automationRecordsDesired(t)
	signed, _ := restorePermitFixture(t, "recover-accounts", now, backup.Name, oplog)
	signed.permit.Request.ManifestSHA256, signed.permit.Request.ConfigurationSHA256 = desired.ManifestRevision(), desired.SHA256()
	p := signed.permit
	intent := hostmongo.PBMStorageWriteIntent{ConfigID: strings.Repeat("1", 24), DocumentSHA256: strings.Repeat("b", 64), ConfigurationSHA256: desired.SHA256(), ManifestSHA256: desired.ManifestRevision(), Epoch: hostmongo.Timestamp{Seconds: 100, Increment: 1}}
	before := PBMStorageReceipt{Schema: "HostPBMStorageV1", ClaimSHA256: p.Request.ClaimSHA256, ContainerID: p.Request.ContainerID, ProtectionSHA256: strings.Repeat("9", 64), Intent: intent,
		Observed: hostmongo.PBMStorageSnapshot{ConfigID: intent.ConfigID, DocumentSHA256: intent.DocumentSHA256, ConfigurationSHA256: intent.ConfigurationSHA256, ManifestSHA256: intent.ManifestSHA256, Epoch: intent.Epoch, ObservedAt: now.Add(-time.Minute)}}
	after := before
	after.Intent.Epoch.Seconds, after.Intent.DocumentSHA256 = 200, strings.Repeat("e", 64)
	after.Observed.Epoch, after.Observed.DocumentSHA256, after.Observed.ObservedAt = after.Intent.Epoch, after.Intent.DocumentSHA256, now.Add(2*time.Second)
	valid := RecoveryAccountsReceipt{Schema: "HostRecoveryAccountsV1", ClaimSHA256: p.Request.ClaimSHA256, Accounts: hostmongo.RecoveredAccounts{RemovedUsers: 2, RootVerified: true, ObservedAt: now.Add(time.Second)}, Storage: after, StartedAt: now, CompletedAt: now.Add(3 * time.Second), Verified: true}
	check := func(r RecoveryAccountsReceipt, succeeded bool) (PBMStorageReceipt, error) {
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		return signed.ValidateRecoveryAccounts(raw, succeeded, desired, before, now.Add(5*time.Second))
	}
	if got, err := check(valid, true); err != nil || got != after {
		t.Fatal(got, err)
	}
	failed := valid
	failed.Verified = false
	if got, err := check(failed, false); err != nil || got != (PBMStorageReceipt{}) {
		t.Fatal("a reported failure must be accepted as a failure and give no storage", got, err)
	}
	for name, change := range map[string]func(*RecoveryAccountsReceipt){
		"administrator not proved":     func(r *RecoveryAccountsReceipt) { r.Accounts.RootVerified = false },
		"PITR was not turned on again": func(r *RecoveryAccountsReceipt) { r.Storage = before },
		"another configuration": func(r *RecoveryAccountsReceipt) {
			r.Storage.Intent.ConfigID = strings.Repeat("2", 24)
			r.Storage.Observed.ConfigID = r.Storage.Intent.ConfigID
		},
		"an earlier epoch": func(r *RecoveryAccountsReceipt) {
			r.Storage.Intent.Epoch.Seconds = 50
			r.Storage.Observed.Epoch = r.Storage.Intent.Epoch
		},
		"another container":            func(r *RecoveryAccountsReceipt) { r.Storage.ContainerID = strings.Repeat("f", 64) },
		"another claim":                func(r *RecoveryAccountsReceipt) { r.ClaimSHA256 = strings.Repeat("f", 64) },
		"started before the permit":    func(r *RecoveryAccountsReceipt) { r.StartedAt = now.Add(-time.Second) },
		"finished in the future":       func(r *RecoveryAccountsReceipt) { r.CompletedAt = now.Add(time.Hour) },
		"success without verification": func(r *RecoveryAccountsReceipt) { r.Verified = false },
	} {
		changed := valid
		change(&changed)
		if _, err := check(changed, true); err == nil {
			t.Fatal(name, "accepted")
		}
	}
	other, _ := restorePermitFixture(t, "recover-data", now, backup.Name, oplog)
	raw, _ := json.Marshal(valid)
	if _, err := other.ValidateRecoveryAccounts(raw, true, desired, before, now.Add(5*time.Second)); err == nil || signed.ValidateRestoreReceipt(raw, true) == nil {
		t.Fatal("receipt accepted for another command")
	}
}
