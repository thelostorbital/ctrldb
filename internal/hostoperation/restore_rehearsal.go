// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// Canary ticks are five minutes apart; a restored point must contain one at
// most two ticks before its recovery second.
const canaryWindow = 10 * time.Minute

// Restore progress is read every restorePollInterval; the resync catalogue
// must appear within resyncLimit and early enough to leave restoreDispatchMargin
// of the base permit for the restore dispatch. Tests shorten the first two.
var restorePollInterval, resyncLimit = 5 * time.Second, 10 * time.Minute

const restoreDispatchMargin = 20 * time.Second

// RestoreRehearsalReceipt is the public result of one restore on an isolated
// target. It contains identities, timestamps and counts only. Verified is set
// only when the restored synthetic canaries match the recovery point.
type RestoreRehearsalReceipt struct {
	Schema       string                            `json:"schema"`
	ClaimSHA256  string                            `json:"claimSHA256"`
	Kind         string                            `json:"kind"`
	Resync       *hostmongo.RestoreDispatchReceipt `json:"resync,omitempty"`
	Backup       hostmongo.BackupSnapshot          `json:"backup"`
	Window       *hostmongo.PITRWindow             `json:"window,omitempty"`
	Restore      hostmongo.RestoreDispatchReceipt  `json:"restore"`
	Progress     hostmongo.RestoreProgress         `json:"progress"`
	Canaries     hostmongo.CanaryObservation       `json:"canaries"`
	RecoverySecs int64                             `json:"recoverySeconds"`
	DispatchedAt time.Time                         `json:"dispatchedAt"`
	CompletedAt  time.Time                         `json:"completedAt"`
	Verified     bool                              `json:"verified"`
}

// restoreRehearsalReader is the native surface; tests substitute it.
type restoreRehearsalReader interface {
	Dispatch(context.Context, hostmongo.RestoreRequest, hostmongo.RestoreDispatchAuthority) (hostmongo.RestoreDispatchReceipt, error)
	CopiedBackup(context.Context, hostmongo.BackupIdentity, string) (hostmongo.BackupSnapshot, error)
	CopiedWindow(context.Context, hostmongo.BackupIdentity, string) (hostmongo.PITRWindow, error)
	Progress(context.Context, hostmongo.RestoreCommandIntent) (hostmongo.RestoreProgress, error)
	Canaries(context.Context) (hostmongo.CanaryObservation, error)
}

type nativeRestoreReader struct {
	id       hostmongo.Identity
	ca       []byte
	password host.Secret
	desired  host.PBMStorageConfiguration
}

func (r nativeRestoreReader) Dispatch(ctx context.Context, q hostmongo.RestoreRequest, a hostmongo.RestoreDispatchAuthority) (hostmongo.RestoreDispatchReceipt, error) {
	return hostmongo.DispatchPBMRestoreCommand(ctx, r.id, r.ca, r.password, q, a)
}
func (r nativeRestoreReader) CopiedBackup(ctx context.Context, b hostmongo.BackupIdentity, source string) (hostmongo.BackupSnapshot, error) {
	return hostmongo.ObserveCopiedPBMBackup(ctx, r.id, r.ca, r.password, r.desired, b, source)
}
func (r nativeRestoreReader) CopiedWindow(ctx context.Context, b hostmongo.BackupIdentity, source string) (hostmongo.PITRWindow, error) {
	return hostmongo.ObserveCopiedPBMPITRWindow(ctx, r.id, r.ca, r.password, r.desired, b, source)
}
func (r nativeRestoreReader) Progress(ctx context.Context, i hostmongo.RestoreCommandIntent) (hostmongo.RestoreProgress, error) {
	return hostmongo.ObservePBMRestore(ctx, r.id, r.ca, r.password, i)
}
func (r nativeRestoreReader) Canaries(ctx context.Context) (hostmongo.CanaryObservation, error) {
	return hostmongo.ObserveCanaries(ctx, r.id, r.ca, r.password)
}

// RehearseRestore performs one signed restore on this isolated target's
// configured copy of the source backups. A base restore first resyncs the
// catalogue so PBM reads only the copy. Every dispatch is create-only and
// never retried; a failed or unverified restore keeps all records.
func (s *InitializedHost) RehearseRestore(ctx context.Context, desired host.PBMStorageConfiguration, permit *SignedRestoreRehearsal) (RestoreRehearsalReceipt, error) {
	fail := func() (RestoreRehearsalReceipt, error) { return RestoreRehearsalReceipt{}, errInitialization }
	if s == nil || ctx == nil || ctx.Err() != nil || permit == nil {
		return fail()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.claim == nil || s.pbm == nil || s.pbm.authority == nil || s.pbm.authority.running == nil || s.pbm.authority.storageStepsIncomplete() || s.pbm.inputs == nil || len(s.pbm.authority.storageEvidence.data) == 0 {
		return fail()
	}
	ctx, cancel := context.WithDeadline(ctx, s.claim.record.Request.ExpiresAt)
	defer cancel()
	c := s.claim
	c.mu.Lock()
	ca, err := readPBMCA(c.root)
	sum := sha256.Sum256(ca)
	c.mu.Unlock()
	defer clear(ca)
	if err != nil || hex.EncodeToString(sum[:]) != c.record.Request.CASHA256 {
		return fail()
	}
	r := c.record.Request
	reader := nativeRestoreReader{hostmongo.Identity{ReplicaSet: r.ReplicaSet, MemberDNS: r.MemberDNS}, ca, s.pbm.inputs.password, desired}
	authority := &hostRestoreAuthority{claim: s.claim.Digest(), permit: permit, records: map[string]jobEvidence{}, baseDone: len(s.restoreBase) != 0}
	authority.verify = func(ctx context.Context) error { return authority.checkHost(ctx, s, desired) }
	authority.store = func(ctx context.Context, name string, value any) error {
		return authority.writeHost(ctx, s.claim, name, value)
	}
	receipt, err := rehearseRestore(ctx, authority, reader, walltime.Now)
	if err == nil && permit.permit.Kind == "restore-base" {
		s.restoreBase = authority.records["restore.base.result.json"].data
	}
	return receipt, err
}

func rehearseRestore(ctx context.Context, a *hostRestoreAuthority, reader restoreRehearsalReader, clock func() time.Time) (RestoreRehearsalReceipt, error) {
	fail := func(r RestoreRehearsalReceipt) (RestoreRehearsalReceipt, error) { return r, errInitialization }
	p := a.permit.permit
	receipt := RestoreRehearsalReceipt{Schema: "HostRestoreRehearsalV1", ClaimSHA256: a.claim, Kind: p.Kind}
	prefix := "restore." + map[string]string{"restore-base": "base", "restore-pitr": "pitr"}[p.Kind]
	if a.check(ctx) != nil || a.write(ctx, prefix+".permit.json", json.RawMessage(a.permit.evidence)) != nil {
		return fail(receipt)
	}
	backup := hostmongo.BackupIdentity{Name: p.BackupName, OperationID: p.BackupName[len("ctrldb-"):]}
	if p.Kind == "restore-base" {
		// The base restore performs the target's only resync. Until it has
		// rebuilt the catalogue from the copy, the entry is absent or still
		// names the source storage, so the observer refuses it.
		a.stage = "resync"
		resync, err := reader.Dispatch(ctx, hostmongo.RestoreRequest{Kind: "resync"}, a)
		receipt.Resync = &resync
		if err != nil {
			return fail(receipt)
		}
		// The copied oplog window, read from the resynced catalogue, is the
		// evidence the controller chooses the point-in-time restore from. PBM
		// inserts the copied chunks while the resync runs, so a window read can
		// fail or grow until it finishes; accept only a window that names the
		// same backup and is unchanged across two reads one poll apart. Live
		// attempt 147 read the window once, 15 seconds after the resync, and
		// compared it with the backup read just before it including the read
		// time, which a real catalogue never repeats.
		var window, previous hostmongo.PITRWindow
		seen := false
		limit := min(resyncLimit, time.Until(p.ValidUntil)-restoreDispatchMargin)
		if limit <= 0 {
			return fail(receipt)
		}
		_, err = pollRestore(ctx, limit, func() (hostmongo.BackupSnapshot, bool, error) {
			b, err := reader.CopiedBackup(ctx, backup, p.SourceMember)
			if err != nil {
				return b, false, nil
			}
			w, err := reader.CopiedWindow(ctx, backup, p.SourceMember)
			if err != nil || !sameCopiedBackup(w.Backup, b) {
				seen = false
				return b, false, nil
			}
			stable := seen && sameCopiedWindow(previous, w)
			previous, window, seen = w, w, true
			return b, stable, nil
		})
		if err != nil {
			return fail(receipt)
		}
		// The window binds the backup as it read it; the controller requires
		// the receipt's backup to be exactly that record.
		receipt.Backup, receipt.Window = window.Backup, &window
	} else {
		if !a.baseDone {
			return fail(receipt)
		}
		window, err := reader.CopiedWindow(ctx, backup, p.SourceMember)
		if err != nil || int64(window.End.Seconds) < int64(p.OplogSeconds) || int64(window.Backup.LastWrite.Seconds) >= int64(p.OplogSeconds) {
			return fail(receipt)
		}
		receipt.Backup, receipt.Window = window.Backup, &window
	}
	if a.check(ctx) != nil {
		return fail(receipt)
	}
	a.stage = "restore"
	receipt.DispatchedAt = clock().UTC()
	restore, err := reader.Dispatch(ctx, hostmongo.RestoreRequest{Kind: "restore", BackupName: p.BackupName, OplogSeconds: p.OplogSeconds}, a)
	receipt.Restore = restore
	if err != nil {
		return fail(receipt)
	}
	progress, err := pollRestore(ctx, 0, func() (hostmongo.RestoreProgress, bool, error) {
		value, err := reader.Progress(ctx, restore.Intent)
		if err != nil {
			return value, false, err
		}
		return value, value.Terminal, nil
	})
	receipt.Progress = progress
	if err != nil || progress.Failed || progress.Status != "done" {
		_ = a.write(context.WithoutCancel(ctx), prefix+".result.json", receipt)
		return fail(receipt)
	}
	receipt.Canaries, err = reader.Canaries(ctx)
	receipt.CompletedAt = clock().UTC()
	receipt.RecoverySecs = int64(receipt.CompletedAt.Sub(receipt.DispatchedAt).Seconds())
	if err == nil {
		receipt.Verified = verifyRestoredCanaries(receipt, p)
	}
	if a.write(context.WithoutCancel(ctx), prefix+".result.json", receipt) != nil || !receipt.Verified {
		return fail(receipt)
	}
	return receipt, nil
}

// verifyRestoredCanaries requires the newest restored synthetic document to
// lie at or before the recovery point and within two canary intervals of it,
// so the node holds the copied data up to, and not after, that point.
func verifyRestoredCanaries(r RestoreRehearsalReceipt, p RestoreRehearsalPermit) bool {
	point := int64(r.Backup.LastWrite.Seconds)
	if p.Kind == "restore-pitr" {
		point = int64(p.OplogSeconds)
	}
	newest := r.Canaries.NewestAt.Unix()
	return r.Canaries.Count > 0 && !r.Canaries.NewestAt.IsZero() && newest <= point && newest >= point-int64(canaryWindow/time.Second)
}

// pollRestore repeats a read every restorePollInterval until it reports done or the
// limit (zero: the caller's deadline) passes. Errors are retried only as
// reads; nothing here dispatches.
func pollRestore[T any](ctx context.Context, limit time.Duration, read func() (T, bool, error)) (T, error) {
	if limit > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, limit)
		defer cancel()
	}
	var last T
	for {
		value, done, err := read()
		if err == nil {
			last = value
			if done {
				return value, nil
			}
		}
		timer := time.NewTimer(restorePollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return last, errInitialization
		case <-timer.C:
		}
	}
}

// sameCopiedBackup reports that a later read of a copied backup found the
// same record; only the read time may differ, and only forward.
func sameCopiedBackup(later, earlier hostmongo.BackupSnapshot) bool {
	if later.ObservedAt.Before(earlier.ObservedAt) {
		return false
	}
	later.ObservedAt = earlier.ObservedAt
	return later == earlier
}

// sameCopiedWindow reports that two reads of a copied oplog window found the
// same backup and chunk index; only the read and cluster times may differ.
func sameCopiedWindow(a, b hostmongo.PITRWindow) bool {
	if !sameCopiedBackup(b.Backup, a.Backup) || b.ObservedAt.Before(a.ObservedAt) {
		return false
	}
	b.Backup, b.ClusterTime, b.ObservedAt = a.Backup, a.ClusterTime, a.ObservedAt
	return a == b
}

// hostRestoreAuthority admits each command once per stage and preserves every
// intent and receipt under the original claim. verify and store are the
// claim-backed custody check and create-only record writer.
type hostRestoreAuthority struct {
	claim    string
	permit   *SignedRestoreRehearsal
	baseDone bool
	verify   func(context.Context) error
	store    func(context.Context, string, any) error
	records  map[string]jobEvidence
	stage    string
	intents  map[string]hostmongo.RestoreCommandIntent
}

func (a *hostRestoreAuthority) check(ctx context.Context) error {
	if a == nil || a.permit == nil || a.verify == nil || ctx == nil || ctx.Err() != nil || !validRestorePermit(a.permit.permit, walltime.Now()) {
		return errInitialization
	}
	return a.verify(ctx)
}

func (a *hostRestoreAuthority) write(ctx context.Context, name string, value any) error {
	if a == nil || a.store == nil || ctx == nil {
		return errInitialization
	}
	return a.store(ctx, name, value)
}

// checkHost binds the permit to this claim, its running PBM container, the
// exact configured copy, the enrolled controller key and current ownership.
func (a *hostRestoreAuthority) checkHost(ctx context.Context, s *InitializedHost, desired host.PBMStorageConfiguration) error {
	c, p := s.claim, a.permit.permit
	if s.pbm == nil || s.pbm.authority == nil || s.pbm.authority.running == nil || a.permit.keySHA256 != c.record.Request.PBMControllerKeySHA256 {
		return errInitialization
	}
	r := c.record.Request
	expected := PBMStorageProtectionRequest{c.Digest(), s.pbm.authority.running.Creation.ContainerID, r.Project, r.Zone, r.InstanceID, r.ManifestSHA256, desired.SHA256(), r.ExpiresAt}
	if p.Request != expected || p.SourceMember == r.MemberDNS+":27017" {
		return errInitialization
	}
	var receipt PBMStorageReceipt
	matches := backupStorageMatches
	if _, resynced := a.intents["resync"]; resynced || a.baseDone {
		matches = restoreStorageMatches
	}
	observed, err := s.pbm.ObserveStorage(ctx, desired)
	if err != nil || json.Unmarshal(s.pbm.authority.storageEvidence.data, &receipt) != nil || !matches(receipt, observed, c.Digest(), desired) {
		return errInitialization
	}
	c.mu.Lock()
	defer c.mu.Unlock()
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

// restoreStorageMatches is backupStorageMatches for a restore target once its
// resync has been dispatched. PBM resets the configuration epoch after a
// successful main-storage resync and again after a logical restore (v2.17.1
// cmd/pbm-agent/resync.go and restore.go), which also changes the document
// bytes. Live attempt 144 stopped when the check after the resync insert saw
// the new epoch. The observer has already compared the storage, pitr and
// backup fields with the approved configuration, so only the epoch, and with
// it the document hash, may change, and the epoch only forward. The same
// document, configuration and manifest are still required.
func restoreStorageMatches(receipt PBMStorageReceipt, observed hostmongo.PBMStorageSnapshot, claim string, desired host.PBMStorageConfiguration) bool {
	was, now := receipt.Intent.Epoch, observed.Epoch
	if now == was {
		return backupStorageMatches(receipt, observed, claim, desired)
	}
	if now.Seconds < was.Seconds || now.Seconds == was.Seconds && now.Increment < was.Increment {
		return false
	}
	observed.Epoch, observed.DocumentSHA256 = was, receipt.Intent.DocumentSHA256
	return backupStorageMatches(receipt, observed, claim, desired)
}

func (a *hostRestoreAuthority) writeHost(_ context.Context, c *Claim, name string, value any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range a.records {
		if verifyEngineRecord(c.root, e.name, e.data, e.identity) != nil {
			return errInitialization
		}
	}
	evidence, err := pbmWrite(c, name, value)
	if err != nil {
		return errInitialization
	}
	a.records[name] = evidence
	return nil
}

func (a *hostRestoreAuthority) recordName(suffix string) string {
	return "restore." + map[string]string{"restore-base": "base", "restore-pitr": "pitr"}[a.permit.permit.Kind] + "." + a.stage + "." + suffix + ".json"
}

func (a *hostRestoreAuthority) BeforeRestoreCommand(ctx context.Context, i hostmongo.RestoreCommandIntent) error {
	if a == nil || a.check(ctx) != nil || hostmongo.VerifyRestoreCommandIntent(i) != nil || i.Kind != map[string]string{"resync": "resync", "restore": "restore"}[a.stage] {
		return errInitialization
	}
	if a.intents == nil {
		a.intents = map[string]hostmongo.RestoreCommandIntent{}
	}
	if _, seen := a.intents[a.stage]; seen {
		return errInitialization
	}
	p := a.permit.permit
	if i.Kind == "restore" && (i.BackupName != p.BackupName || i.OplogSeconds != p.OplogSeconds) {
		return errInitialization
	}
	a.intents[a.stage] = i
	return a.write(ctx, a.recordName("intent"), struct {
		Schema      string                         `json:"schema"`
		ClaimSHA256 string                         `json:"claimSHA256"`
		Intent      hostmongo.RestoreCommandIntent `json:"intent"`
	}{"HostRestoreCommandIntentV1", a.claim, i})
}

func (a *hostRestoreAuthority) RevalidateRestoreCommand(ctx context.Context, i hostmongo.RestoreCommandIntent) error {
	if a == nil || a.intents == nil || a.intents[a.stage] != i {
		return errInitialization
	}
	return a.check(ctx)
}

func (a *hostRestoreAuthority) RecordRestoreCommand(ctx context.Context, r hostmongo.RestoreDispatchReceipt) error {
	if a == nil || a.intents == nil || a.intents[a.stage] != r.Intent || !r.Dispatched {
		return errInitialization
	}
	return a.write(ctx, a.recordName("result"), struct {
		Schema      string                           `json:"schema"`
		ClaimSHA256 string                           `json:"claimSHA256"`
		Receipt     hostmongo.RestoreDispatchReceipt `json:"receipt"`
	}{"HostRestoreCommandResultV1", a.claim, r})
}

var _ hostmongo.RestoreDispatchAuthority = (*hostRestoreAuthority)(nil)
