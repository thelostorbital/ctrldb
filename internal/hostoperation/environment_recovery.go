// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// RecoveryAccountsReceipt is the public result of a recovery's last command:
// the accounts taken over, and the storage configuration with PITR on again,
// which every later step of the deployment checks against.
type RecoveryAccountsReceipt struct {
	Schema      string                      `json:"schema"`
	ClaimSHA256 string                      `json:"claimSHA256"`
	Accounts    hostmongo.RecoveredAccounts `json:"accounts"`
	Storage     PBMStorageReceipt           `json:"storage"`
	StartedAt   time.Time                   `json:"startedAt"`
	CompletedAt time.Time                   `json:"completedAt"`
	Verified    bool                        `json:"verified"`
}

// recovered reports that all three recovery commands completed on this host.
func (s *InitializedHost) recovered() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recoveryStep == 3
}

// RecoverStep runs the next signed recovery command of a deployment that
// replaces a lost environment. The order is fixed, every command names the
// same reviewed backup and recovery second, and nothing is retried:
//
//  1. recover-catalog holds PITR off and catalogues the copied backup;
//  2. recover-data restores it, replaying the copied oplog to that second;
//  3. recover-accounts takes over the restored accounts and turns PITR on.
func (s *InitializedHost) RecoverStep(ctx context.Context, desired host.PBMStorageConfiguration, permit *SignedRestoreRehearsal) (any, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || permit == nil {
		return nil, errInitialization
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := permit.permit
	step := map[string]int{"recover-catalog": 0, "recover-data": 1, "recover-accounts": 2}
	position, known := step[p.Kind]
	if !known || s.recoveryStep != position || (position == 0) != (s.recoveryPermit == nil) ||
		(s.recoveryPermit != nil && (p.BackupName != s.recoveryPermit.BackupName || p.SourceMember != s.recoveryPermit.SourceMember || p.OplogSeconds != s.recoveryPermit.OplogSeconds || p.Request != s.recoveryPermit.Request)) ||
		s.accessAttempted || !s.escrowComplete || s.recovery == nil {
		return nil, errInitialization
	}
	// A failed command leaves the step consumed: -1 admits no other.
	s.recoveryStep = -1
	s.recoveryPermit = &p
	ctx, reader, authority, done, err := s.openRestore(ctx, desired, permit)
	if err != nil {
		return nil, errInitialization
	}
	defer done()
	authority.paused = s.recoveryPaused
	var receipt any
	switch position {
	case 0:
		pause := func(ctx context.Context) error {
			observed, err := s.pbm.ObserveStorage(ctx, desired)
			if err != nil {
				return errInitialization
			}
			paused, err := hostmongo.SetPBMPITRForMaintenance(ctx, reader.id, reader.ca, reader.password, desired, hostmongo.PBMPITRMaintenanceState{Storage: observed, Enabled: true}, false, recoveryPITR{authority, "pause"})
			if err != nil {
				return errInitialization
			}
			authority.paused = &paused
			s.recoveryPaused = &paused
			return nil
		}
		receipt, err = catalogueRecovery(ctx, authority, reader, pause)
	case 1:
		receipt, err = restoreRecovery(ctx, authority, reader, walltime.Now)
	default:
		receipt, err = s.takeOverRecovery(ctx, desired, reader, authority)
	}
	if err != nil {
		return receipt, errInitialization
	}
	s.recoveryStep = position + 1
	return receipt, nil
}

// recoveryPITR admits and records one change of pitr.enabled inside a
// recovery command, under that command's own permit.
type recoveryPITR struct {
	authority *hostRestoreAuthority
	change    string
}

func (r recoveryPITR) BeforePBMPITRMaintenance(ctx context.Context, i hostmongo.PBMPITRMaintenanceIntent) error {
	if r.authority.check(ctx) != nil || i.Enabled != (r.change == "resume") {
		return errInitialization
	}
	return r.authority.write(ctx, "restore."+restoreRecordKeys[r.authority.permit.permit.Kind]+"."+r.change+".intent.json", struct {
		Schema      string                             `json:"schema"`
		ClaimSHA256 string                             `json:"claimSHA256"`
		Intent      hostmongo.PBMPITRMaintenanceIntent `json:"intent"`
	}{"HostRecoveryPITRIntentV1", r.authority.claim, i})
}

// RevalidatePBMPITRMaintenance runs while the configuration is changing, so it
// checks the operation's custody but not which of the two states is stored;
// the change itself is conditional on the exact earlier document.
func (r recoveryPITR) RevalidatePBMPITRMaintenance(ctx context.Context, _ hostmongo.PBMPITRMaintenanceIntent) error {
	return r.authority.checkCustody(ctx)
}

func (r recoveryPITR) RecordPBMPITRMaintenance(ctx context.Context, i hostmongo.PBMPITRMaintenanceIntent, after hostmongo.PBMPITRMaintenanceState) error {
	return r.authority.write(context.WithoutCancel(ctx), "restore."+restoreRecordKeys[r.authority.permit.permit.Kind]+"."+r.change+".result.json", struct {
		Schema      string                             `json:"schema"`
		ClaimSHA256 string                             `json:"claimSHA256"`
		Intent      hostmongo.PBMPITRMaintenanceIntent `json:"intent"`
		After       hostmongo.PBMPITRMaintenanceState  `json:"after"`
	}{"HostRecoveryPITRResultV1", r.authority.claim, i, after})
}

// RevalidateRecoveredAccounts repeats the full custody check before each
// account change.
func (a *hostRestoreAuthority) RevalidateRecoveredAccounts(ctx context.Context) error {
	return a.check(ctx)
}

func catalogueRecovery(ctx context.Context, a *hostRestoreAuthority, reader restoreRehearsalReader, pause func(context.Context) error) (RestoreRehearsalReceipt, error) {
	p := a.permit.permit
	receipt := RestoreRehearsalReceipt{Schema: "HostRestoreRehearsalV1", ClaimSHA256: a.claim, Kind: p.Kind}
	if a.check(ctx) != nil || a.write(ctx, "restore.catalog.permit.json", json.RawMessage(a.permit.evidence)) != nil || pause(ctx) != nil {
		return receipt, errInitialization
	}
	backup := hostmongo.BackupIdentity{Name: p.BackupName, OperationID: p.BackupName[len("ctrldb-"):]}
	if resyncCatalogue(ctx, a, reader, backup, &receipt, p.OplogSeconds != 0) != nil {
		return receipt, errInitialization
	}
	receipt.Verified = receipt.Window == nil || recoveryWindowReaches(*receipt.Window, receipt.Backup, p.OplogSeconds)
	if a.write(context.WithoutCancel(ctx), "restore.catalog.result.json", receipt) != nil || !receipt.Verified {
		receipt.Verified = false
		return receipt, errInitialization
	}
	return receipt, nil
}

func restoreRecovery(ctx context.Context, a *hostRestoreAuthority, reader restoreRehearsalReader, clock func() time.Time) (RestoreRehearsalReceipt, error) {
	p := a.permit.permit
	receipt := RestoreRehearsalReceipt{Schema: "HostRestoreRehearsalV1", ClaimSHA256: a.claim, Kind: p.Kind}
	if a.check(ctx) != nil || a.write(ctx, "restore.data.permit.json", json.RawMessage(a.permit.evidence)) != nil {
		return receipt, errInitialization
	}
	backup := hostmongo.BackupIdentity{Name: p.BackupName, OperationID: p.BackupName[len("ctrldb-"):]}
	if p.OplogSeconds == 0 {
		copied, err := reader.CopiedBackup(ctx, backup, p.SourceMember)
		if err != nil {
			return receipt, errInitialization
		}
		receipt.Backup = copied
	} else {
		window, err := reader.CopiedWindow(ctx, backup, p.SourceMember)
		if err != nil || !recoveryWindowReaches(window, window.Backup, p.OplogSeconds) {
			return receipt, errInitialization
		}
		receipt.Backup, receipt.Window = window.Backup, &window
	}
	return restoreCopiedBackup(ctx, a, reader, clock, "restore.data", receipt)
}

// takeOverRecovery makes the restored accounts this deployment's own, turns
// PITR on again and replaces the storage evidence later steps compare with.
func (s *InitializedHost) takeOverRecovery(ctx context.Context, desired host.PBMStorageConfiguration, reader nativeRestoreReader, a *hostRestoreAuthority) (RecoveryAccountsReceipt, error) {
	receipt := RecoveryAccountsReceipt{Schema: "HostRecoveryAccountsV1", ClaimSHA256: a.claim, StartedAt: walltime.Now()}
	fail := func() (RecoveryAccountsReceipt, error) { return receipt, errInitialization }
	if a.check(ctx) != nil || a.write(ctx, "restore.accounts.permit.json", json.RawMessage(a.permit.evidence)) != nil {
		return fail()
	}
	value, err := (&escrowAuthority{state: s}).recoveryValue(ctx, "recovery/root-password")
	if err != nil {
		return fail()
	}
	root, err := host.DatabasePasswordFromBytes(value)
	clear(value)
	if err != nil {
		return fail()
	}
	operation := s.claim.record.Request.OperationID
	if receipt.Accounts, err = hostmongo.TakeOverRecoveredAccounts(ctx, reader.id, reader.ca, reader.password, root, operation, a); err != nil {
		return fail()
	}
	paused, err := s.pbm.observePausedStorage(ctx, desired)
	if err != nil || !sameRecoveryStorage(*a.paused, paused) {
		return fail()
	}
	resumed, err := hostmongo.SetPBMPITRForMaintenance(ctx, reader.id, reader.ca, reader.password, desired, paused, true, recoveryPITR{a, "resume"})
	if err != nil {
		return fail()
	}
	var original PBMStorageReceipt
	if json.Unmarshal(s.pbm.authority.storageEvidence.data, &original) != nil {
		return fail()
	}
	current := original
	current.Observed = resumed.Storage
	current.Intent.Epoch, current.Intent.DocumentSHA256 = resumed.Storage.Epoch, resumed.Storage.DocumentSHA256
	if !backupStorageMatches(current, resumed.Storage, a.claim, desired) || a.write(ctx, "pbm.storage.recovered.json", current) != nil {
		return fail()
	}
	// From here on the approved configuration itself is stored again, under
	// its new epoch; the original storage record stays on disk unchanged.
	s.pbm.authority.job.mu.Lock()
	s.pbm.authority.storageEvidence = a.records["pbm.storage.recovered.json"]
	s.pbm.authority.job.mu.Unlock()
	a.paused, s.recoveryPaused = nil, nil
	receipt.Storage, receipt.CompletedAt = current, walltime.Now()
	if a.check(ctx) != nil {
		return fail()
	}
	receipt.Verified = true
	if a.write(ctx, "restore.accounts.result.json", receipt) != nil {
		receipt.Verified = false
		return fail()
	}
	return receipt, nil
}

// sameRecoveryStorage accepts the storage state a recovery paused, whose epoch
// PBM moves forward after its resync and its restore (see
// restoreStorageMatches).
func sameRecoveryStorage(was, now hostmongo.PBMPITRMaintenanceState) bool {
	a, b := was.Storage, now.Storage
	return !was.Enabled && !now.Enabled && a.ConfigID != "" && b.ConfigID == a.ConfigID && b.ConfigurationSHA256 == a.ConfigurationSHA256 && b.ManifestSHA256 == a.ManifestSHA256 &&
		timestampAtLeast(b.Epoch, a.Epoch) && !b.ObservedAt.Before(a.ObservedAt)
}

func (s *StartedPBM) pausedStorageCurrent(ctx context.Context, desired host.PBMStorageConfiguration, paused hostmongo.PBMPITRMaintenanceState) error {
	observed, err := s.observePausedStorage(ctx, desired)
	if err != nil || !sameRecoveryStorage(paused, observed) {
		return errInitialization
	}
	return nil
}

// recoveryWindowReaches requires the copied oplog to follow the backup and to
// hold the whole reviewed recovery second's log.
func recoveryWindowReaches(w hostmongo.PITRWindow, b hostmongo.BackupSnapshot, oplog uint32) bool {
	return oplog != 0 && w.Backup == b && oplog > b.LastWrite.Seconds && w.End.Seconds >= oplog
}

// validRecoveryCatalog checks a completed catalogue step: PBM's one resync,
// then the reviewed backup and, when the recovery replays the oplog, a window
// that reaches the reviewed second. Nothing was restored yet.
func validRecoveryCatalog(r RestoreRehearsalReceipt, p RestoreRehearsalPermit) error {
	if !r.Verified || r.Backup.Name != p.BackupName || r.Resync == nil || r.Resync.Intent.Kind != "resync" || hostmongo.VerifyRestoreCommandIntent(r.Resync.Intent) != nil ||
		!r.Resync.Dispatched || !r.Resync.Acknowledged || !r.Resync.ReadbackVerified || r.Restore != (hostmongo.RestoreDispatchReceipt{}) || (r.Window == nil) != (p.OplogSeconds == 0) ||
		r.Resync.Intent.Timestamp < p.ObservedAt.Unix() || r.Resync.Intent.Timestamp >= p.Request.ExpiresAt.Unix() {
		return errInitialization
	}
	if r.Window != nil && !recoveryWindowReaches(*r.Window, r.Backup, p.OplogSeconds) {
		return errInitialization
	}
	return nil
}

// ValidateRecoveryAccounts checks a host's reported account takeover against
// its permit and the storage this deployment configured before the recovery.
// It returns the storage receipt that later steps must bind.
func (s *SignedRestoreRehearsal) ValidateRecoveryAccounts(raw []byte, succeeded bool, desired host.PBMStorageConfiguration, before PBMStorageReceipt, now time.Time) (PBMStorageReceipt, error) {
	fail := func() (PBMStorageReceipt, error) { return PBMStorageReceipt{}, errInitialization }
	var r RecoveryAccountsReceipt
	if s == nil || s.permit.Kind != "recover-accounts" || len(raw) == 0 || len(raw) > 64<<10 || json.Unmarshal(raw, &r) != nil {
		return fail()
	}
	canonical, err := json.Marshal(r)
	p := s.permit
	if err != nil || !bytes.Equal(canonical, raw) || r.Schema != "HostRecoveryAccountsV1" || r.ClaimSHA256 != p.Request.ClaimSHA256 || r.Verified != succeeded {
		return fail()
	}
	if !succeeded {
		return PBMStorageReceipt{}, nil
	}
	o, b := r.Storage.Observed, before.Observed
	if !r.Accounts.RootVerified || r.Accounts.RemovedUsers < 0 || r.Accounts.RemovedRoles < 0 || r.Accounts.ObservedAt.IsZero() ||
		r.StartedAt.Before(p.ObservedAt) || r.Accounts.ObservedAt.Before(r.StartedAt) || r.CompletedAt.Before(r.Accounts.ObservedAt) || r.CompletedAt.After(now) || !r.CompletedAt.Before(p.Request.ExpiresAt) ||
		r.Storage.ContainerID != p.Request.ContainerID || r.Storage.ProtectionSHA256 != before.ProtectionSHA256 || !backupStorageMatches(r.Storage, o, p.Request.ClaimSHA256, desired) ||
		b.ConfigID == "" || o.ConfigID != b.ConfigID || o.Epoch == b.Epoch || !timestampAtLeast(o.Epoch, b.Epoch) || o.DocumentSHA256 == b.DocumentSHA256 {
		return fail()
	}
	return r.Storage, nil
}

// ValidRecoveryPermit is the controller's check of a recovery command before
// it signs or sends it: this claim's own request, the reviewed backup of
// another member, and after the catalogue step exactly what it catalogued.
func ValidRecoveryPermit(v *SignedRestoreRehearsal, kind string, expected PBMStorageProtectionRequest, member string, catalog *RestoreRehearsalReceipt) bool {
	if v == nil || v.permit.Kind != kind || v.permit.Request != expected || v.permit.SourceMember == member+":27017" {
		return false
	}
	p := v.permit
	if kind == "recover-catalog" {
		return catalog == nil
	}
	return catalog != nil && catalog.Verified && p.BackupName == catalog.Backup.Name && (catalog.Window == nil) == (p.OplogSeconds == 0) &&
		(catalog.Window == nil || recoveryWindowReaches(*catalog.Window, catalog.Backup, p.OplogSeconds))
}

// observePausedStorage is ObserveStorage while a recovery holds PITR off.
func (s *StartedPBM) observePausedStorage(ctx context.Context, desired host.PBMStorageConfiguration) (hostmongo.PBMPITRMaintenanceState, error) {
	var state hostmongo.PBMPITRMaintenanceState
	err := s.observeStorageWith(ctx, desired, func(ctx context.Context, id hostmongo.Identity, ca []byte) error {
		observed, err := hostmongo.ObservePausedPBMStorage(ctx, id, ca, s.inputs.password, desired)
		state = observed
		return err
	})
	if err != nil {
		return hostmongo.PBMPITRMaintenanceState{}, errEngineInstall
	}
	return state, nil
}
