// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// DispatchBackup uses the original initialized host, not a reopened claim or
// public callback authority. It consumes one attempt and preserves all records
// on failure. A successful dispatch does not certify backup completion.
func (s *InitializedHost) DispatchBackup(ctx context.Context, desired host.PBMStorageConfiguration, permit *SignedPBMBackupProtection) (hostmongo.BackupDispatchReceipt, error) {
	var timer *phaseTimer
	fail := func(stage string) (hostmongo.BackupDispatchReceipt, error) {
		return hostmongo.BackupDispatchReceipt{}, backupStageError{stage, timer.String()}
	}
	if s == nil || ctx == nil || ctx.Err() != nil || permit == nil {
		return fail("state")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.claim == nil || s.pbm == nil || s.pbm.authority == nil || s.recovery == nil {
		return fail("state")
	}
	if !s.pbm.authority.consumeBackupAttempt() {
		return fail("attempt")
	}
	ctx, cancel := context.WithDeadline(ctx, s.claim.record.Request.ExpiresAt)
	defer cancel()
	ctx, timer = withPhaseTimer(ctx)
	authority := &hostBackupAuthority{host: s, desired: desired, permit: permit, records: map[string]jobEvidence{}}
	if stage := authority.checkStage(ctx); stage != "" {
		return fail("check-" + stage)
	}
	if authority.write(ctx, "pbm.backup.protection.json", json.RawMessage(permit.evidence)) != nil {
		return fail(accessContextStage(ctx, "protection-write"))
	}
	c := s.claim
	c.mu.Lock()
	ca, err := readPBMCA(c.root)
	sum := sha256.Sum256(ca)
	c.mu.Unlock()
	defer clear(ca)
	if err != nil || hex.EncodeToString(sum[:]) != c.record.Request.CASHA256 {
		return fail("ca")
	}
	receipt, err := hostmongo.DispatchPBMBackup(ctx, hostmongo.Identity{ReplicaSet: c.record.Request.ReplicaSet, MemberDNS: c.record.Request.MemberDNS}, ca, s.pbm.inputs.password, desired, authority)
	if err != nil {
		stage := "dispatch"
		if authority.stage != "" {
			stage += "-" + authority.stage
		}
		return receipt, backupStageError{accessContextStage(ctx, stage), timer.String()}
	}
	if authority.result == nil || *authority.result != receipt {
		return receipt, backupStageError{"result", timer.String()}
	}
	if stage := authority.checkStage(ctx); stage != "" {
		return receipt, backupStageError{"final-check-" + stage, timer.String()}
	}
	return receipt, nil
}

// backupStageError names the fixed check at which a backup dispatch stopped,
// so the host log can say which (live attempts 118 and 119 stopped before
// any backup record with no reason), and the time each timed check used
// (see phaseTimer). It carries no database or provider text.
type backupStageError struct{ stage, timing string }

func (e backupStageError) Error() string        { return errInitialization.Error() }
func (e backupStageError) Is(target error) bool { return target == errInitialization }

// BackupFailedStage returns the fixed stage of a failed backup dispatch, or
// "" for any other error.
func BackupFailedStage(err error) string {
	var e backupStageError
	if errors.As(err, &e) {
		return e.stage
	}
	return ""
}

// BackupFailedTiming returns the phase timing summary of a failed backup
// dispatch, or "" for any other error.
func BackupFailedTiming(err error) string {
	var e backupStageError
	if errors.As(err, &e) {
		return e.timing
	}
	return ""
}

type hostBackupAuthority struct {
	dispatchAdmitted bool
	stage            string // first failed check inside the PBM dispatch
	host             *InitializedHost
	desired          host.PBMStorageConfiguration
	permit           *SignedPBMBackupProtection
	records          map[string]jobEvidence
	intent           *hostmongo.BackupCommandIntent
	result           *hostmongo.BackupDispatchReceipt
}

func (a *hostBackupAuthority) check(ctx context.Context) error {
	if stage := a.checkStage(ctx); stage != "" {
		if a != nil && a.stage == "" {
			a.stage = stage
		}
		return errInitialization
	}
	return nil
}

// checkStage returns "" when every backup gate holds, else the fixed name of
// the first that failed, with -deadline or -canceled when the context ended.
func (a *hostBackupAuthority) checkStage(ctx context.Context) string {
	if a == nil || a.host == nil || a.host.claim == nil || a.permit == nil || ctx == nil {
		return "state"
	}
	if ctx.Err() != nil {
		return accessContextStage(ctx, "context")
	}
	if !validBackupPermit(a.permit.permit, walltime.Now()) {
		return "permit"
	}
	s, c, p := a.host, a.host.claim, a.permit.permit
	if s.pbm == nil || s.pbm.authority == nil || s.pbm.authority.running == nil || s.pbm.authority.storageStepsIncomplete() || s.recovery == nil || len(s.pbm.authority.storageEvidence.data) == 0 {
		return "storage-state"
	}
	if a.permit.keySHA256 != c.record.Request.PBMControllerKeySHA256 {
		return "permit-key"
	}
	r := c.record.Request
	expected := PBMStorageProtectionRequest{c.Digest(), s.pbm.authority.running.Creation.ContainerID, r.Project, r.Zone, r.InstanceID, r.ManifestSHA256, a.desired.SHA256(), r.ExpiresAt}
	if p.Request != expected {
		return "request"
	}
	started := time.Now()
	observed, err := s.pbm.ObserveStorage(ctx, a.desired)
	phaseSince(ctx, "check-observe", started)
	if err != nil {
		return accessContextStage(ctx, "storage-observe")
	}
	started = time.Now()
	err = s.recovery.Verify(ctx, walltime.Now())
	phaseSince(ctx, "check-recovery", started)
	if err != nil {
		return accessContextStage(ctx, backupRecoveryStage(err))
	}
	var receipt PBMStorageReceipt
	if json.Unmarshal(s.pbm.authority.storageEvidence.data, &receipt) != nil || !backupStorageMatches(receipt, observed, c.Digest(), a.desired) || receipt.ContainerID != expected.ContainerID {
		return "storage-receipt"
	}
	if observed.ConfigID != p.StorageConfigID || observed.DocumentSHA256 != p.StorageDocumentSHA256 || observed.Epoch != p.StorageEpoch {
		return "storage-permit"
	}
	if !validBackupPermit(p, walltime.Now()) {
		return "permit-after-observe"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	defer phaseSince(ctx, "check-records", time.Now())
	if a.recordsCurrent(ctx) != nil {
		return accessContextStage(ctx, "records")
	}
	return ""
}

// backupRecoveryStage names which part of the staged-input recheck failed.
func backupRecoveryStage(err error) string {
	switch {
	case errors.Is(err, errHostIdentity):
		return "recovery-identity"
	case errors.Is(err, errControllerOwnership):
		return "recovery-ownership"
	case errors.Is(err, errMongoKernel):
		return "recovery-kernel"
	}
	return "recovery-inputs"
}

// Caller holds claim.mu. This deliberately checks original custody without
// granting fresh mutation permission; result preservation survives cancellation.
func (a *hostBackupAuthority) recordsCurrent(ctx context.Context) error {
	c := a.host.claim
	if c.checkOwnership(ctx) != nil {
		return errInitialization
	}
	for _, e := range a.records {
		if verifyEngineRecord(c.root, e.name, e.data, e.identity) != nil {
			return errInitialization
		}
	}
	return nil
}
func (a *hostBackupAuthority) write(ctx context.Context, name string, value any) error {
	c := a.host.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	if a.recordsCurrent(ctx) != nil {
		return errInitialization
	}
	evidence, err := pbmWrite(c, name, value)
	if err != nil {
		return errInitialization
	}
	a.records[name] = evidence
	return nil
}
func (a *hostBackupAuthority) BeforeBackupCommand(ctx context.Context, intent hostmongo.BackupCommandIntent) error {
	if a == nil || a.intent != nil || a.check(ctx) != nil {
		return errInitialization
	}
	if a.checkAvailability(ctx) != nil {
		a.stage = accessContextStage(ctx, "availability")
		return errInitialization
	}
	if len(a.records["pbm.backup.protection.json"].data) == 0 || !validBackupCommandIntent(intent, a.desired, walltime.Now()) {
		a.stage = "intent"
		return errInitialization
	}
	copy := intent
	a.intent = &copy
	return a.write(ctx, "pbm.backup.intent.json", struct {
		Schema      string                        `json:"schema"`
		ClaimSHA256 string                        `json:"claimSHA256"`
		Intent      hostmongo.BackupCommandIntent `json:"intent"`
	}{"HostPBMBackupIntentV1", a.host.claim.Digest(), intent})
}
func (a *hostBackupAuthority) RevalidateBackupCommand(ctx context.Context, intent hostmongo.BackupCommandIntent) error {
	if a == nil || a.intent == nil || *a.intent != intent || len(a.records["pbm.backup.intent.json"].data) == 0 {
		return errInitialization
	}
	if a.check(ctx) != nil {
		return errInitialization
	}
	if !a.dispatchAdmitted {
		if a.checkAvailability(ctx) != nil {
			if a.stage == "" {
				a.stage = accessContextStage(ctx, "availability")
			}
			return errInitialization
		}
		a.dispatchAdmitted = true
	}
	return nil
}

type backupDispatchRecord struct {
	Schema      string                          `json:"schema"`
	ClaimSHA256 string                          `json:"claimSHA256"`
	Receipt     hostmongo.BackupDispatchReceipt `json:"receipt"`
}

func (a *hostBackupAuthority) RecordBackupCommand(ctx context.Context, receipt hostmongo.BackupDispatchReceipt) error {
	if a == nil || a.host == nil || a.host.pbm == nil || a.host.pbm.authority == nil || a.host.pbm.authority.job == nil || a.intent == nil || a.result != nil || receipt.Intent != *a.intent || !receipt.Dispatched || receipt.ReadbackVerified && !receipt.Acknowledged || len(a.records["pbm.backup.intent.json"].data) == 0 {
		return errInitialization
	}
	if a.write(ctx, "pbm.backup.result.json", backupDispatchRecord{"HostPBMBackupDispatchV1", a.host.claim.Digest(), receipt}) != nil {
		return errInitialization
	}
	p := a.host.pbm.authority
	p.job.mu.Lock()
	p.backupEvidence = a.records["pbm.backup.result.json"]
	p.job.mu.Unlock()
	copy := receipt
	a.result = &copy
	return nil
}
func validBackupCommandIntent(i hostmongo.BackupCommandIntent, desired host.PBMStorageConfiguration, now time.Time) bool {
	id, err := hex.DecodeString(i.Backup.OperationID)
	return err == nil && len(id) == 12 && i.Backup.OperationID != "000000000000000000000000" && hex.EncodeToString(id) == i.Backup.OperationID && i.Backup.Name == "ctrldb-"+i.Backup.OperationID && hashPattern.MatchString(i.DocumentSHA256) && i.ConfigurationSHA256 == desired.SHA256() && i.ConfigurationSHA256 != "" && i.Timestamp > 0 && i.Timestamp <= now.Unix() && now.Unix()-i.Timestamp <= 30
}

var _ hostmongo.BackupDispatchAuthority = (*hostBackupAuthority)(nil)

func (a *pbmServiceAuthority) consumeBackupAttempt() bool {
	if a == nil || a.job == nil {
		return false
	}
	a.job.mu.Lock()
	defer a.job.mu.Unlock()
	if a.backupAttempted {
		return false
	}
	a.backupAttempted = true
	return true
}

func (a *hostBackupAuthority) checkAvailability(ctx context.Context) error {
	defer phaseSince(ctx, "availability", time.Now())
	c := a.host.claim
	c.mu.Lock()
	ca, err := readPBMCA(c.root)
	sum := sha256.Sum256(ca)
	c.mu.Unlock()
	defer clear(ca)
	if err != nil || hex.EncodeToString(sum[:]) != c.record.Request.CASHA256 {
		return errInitialization
	}
	if hostmongo.CheckBackupAvailability(ctx, hostmongo.Identity{ReplicaSet: c.record.Request.ReplicaSet, MemberDNS: c.record.Request.MemberDNS}, ca, a.host.pbm.inputs.password, a.permit.permit.StorageEpoch) != nil || !validBackupPermit(a.permit.permit, walltime.Now()) {
		return errInitialization
	}
	return nil
}
