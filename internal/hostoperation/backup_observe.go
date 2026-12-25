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

// ObserveBackup binds PBM's completed-backup metadata to the original live
// installation and its own successfully configured storage. The caller must
// supply command identity matching the original retained dispatch receipt. This read-only
// report is not proof of stored data, restoration, DR replication or closure.
func (s *InitializedHost) ObserveBackup(ctx context.Context, desired host.PBMStorageConfiguration, backup hostmongo.BackupIdentity) (hostmongo.BackupSnapshot, error) {
	return observeHostBackup(s, ctx, desired, backup, hostmongo.ObservePBMBackup)
}

// ObserveBackupProgress reports only the original attempted dispatch. It never
// retries missing work or treats a reported done status as recovery proof.
func (s *InitializedHost) ObserveBackupProgress(ctx context.Context, desired host.PBMStorageConfiguration, backup hostmongo.BackupIdentity) (hostmongo.BackupProgress, error) {
	return observeHostBackup(s, ctx, desired, backup, hostmongo.ObservePBMBackupProgress)
}

// ObservePITRBridge derives the restore point from fresh original-backup metadata
// and checks the first finalized covering chunk under the same retained custody.
// It does not certify stored bytes or a continuous recovery window through now.
func (s *InitializedHost) ObservePITRBridge(ctx context.Context, desired host.PBMStorageConfiguration, backup hostmongo.BackupIdentity) (hostmongo.PITRBridge, error) {
	return observeHostBackup(s, ctx, desired, backup, hostmongo.ObservePBMPITRBridge)
}

// ObservePITRWindow checks the indexed chain under the original backup dispatch
// custody. Its actual end must be evaluated for freshness separately; it does
// not establish stored-object integrity or permit operation release.
func (s *InitializedHost) ObservePITRWindow(ctx context.Context, desired host.PBMStorageConfiguration, backup hostmongo.BackupIdentity) (hostmongo.PITRWindow, error) {
	return observeHostBackup(s, ctx, desired, backup, hostmongo.ObservePBMPITRWindow)
}

func observeHostBackup[T any](s *InitializedHost, ctx context.Context, desired host.PBMStorageConfiguration, backup hostmongo.BackupIdentity, observe func(context.Context, hostmongo.Identity, []byte, host.Secret, host.PBMStorageConfiguration, hostmongo.BackupIdentity) (T, error)) (T, error) {
	fail := func() (T, error) { var zero T; return zero, errInitialization }
	if s == nil || ctx == nil || ctx.Err() != nil || observe == nil {
		return fail()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.claim == nil || s.pbm == nil || s.pbm.authority == nil || s.recovery == nil || len(s.pbm.authority.storageEvidence.data) == 0 || s.backupDispatched(ctx, desired, backup) != nil {
		return fail()
	}
	ctx, cancel := context.WithDeadline(ctx, s.claim.record.Request.ExpiresAt)
	defer cancel()
	ctx, stop := context.WithTimeout(ctx, 60*time.Second)
	defer stop()
	before, err := s.pbm.ObserveStorage(ctx, desired)
	if err != nil || s.recovery.Verify(ctx, walltime.Now()) != nil {
		return fail()
	}
	var receipt PBMStorageReceipt
	if json.Unmarshal(s.pbm.authority.storageEvidence.data, &receipt) != nil || !backupStorageMatches(receipt, before, s.claim.Digest(), desired) {
		return fail()
	}
	c := s.claim
	c.mu.Lock()
	ca, err := readPBMCA(c.root)
	sum := sha256.Sum256(ca)
	c.mu.Unlock()
	defer clear(ca)
	if err != nil || hex.EncodeToString(sum[:]) != c.record.Request.CASHA256 {
		return fail()
	}
	observed, err := observe(ctx, hostmongo.Identity{ReplicaSet: c.record.Request.ReplicaSet, MemberDNS: c.record.Request.MemberDNS}, ca, s.pbm.inputs.password, desired, backup)
	if err != nil {
		return fail()
	}
	after, err := s.pbm.ObserveStorage(ctx, desired)
	if err != nil || !backupStorageMatches(receipt, after, c.Digest(), desired) || s.recovery.Verify(ctx, walltime.Now()) != nil || s.backupDispatched(ctx, desired, backup) != nil || ctx.Err() != nil {
		return fail()
	}
	return observed, nil
}
func backupStorageMatches(receipt PBMStorageReceipt, observed hostmongo.PBMStorageSnapshot, claim string, desired host.PBMStorageConfiguration) bool {
	intent := receipt.Intent
	return receipt.Schema == "HostPBMStorageV1" && receipt.ClaimSHA256 == claim && hashPattern.MatchString(claim) && hashPattern.MatchString(receipt.ProtectionSHA256) && hashPattern.MatchString(receipt.ContainerID) && validStorageIntent(intent, desired) && observed.ConfigID == intent.ConfigID && observed.DocumentSHA256 == intent.DocumentSHA256 && observed.ConfigurationSHA256 == intent.ConfigurationSHA256 && observed.ManifestSHA256 == intent.ManifestSHA256 && observed.Epoch == intent.Epoch && receipt.Observed.ConfigID == intent.ConfigID && receipt.Observed.DocumentSHA256 == intent.DocumentSHA256 && receipt.Observed.Epoch == intent.Epoch && receipt.Observed.ConfigurationSHA256 == intent.ConfigurationSHA256 && receipt.Observed.ManifestSHA256 == intent.ManifestSHA256 && !receipt.Observed.ObservedAt.IsZero() && !observed.ObservedAt.Before(receipt.Observed.ObservedAt)
}

func (s *InitializedHost) backupDispatched(ctx context.Context, desired host.PBMStorageConfiguration, backup hostmongo.BackupIdentity) error {
	if s == nil || s.claim == nil || s.pbm == nil || s.pbm.authority == nil || s.pbm.authority.job == nil {
		return errInitialization
	}
	p, c := s.pbm.authority, s.claim
	p.job.mu.Lock()
	e := p.backupEvidence
	p.job.mu.Unlock()
	if e.name != "pbm.backup.result.json" || len(e.data) == 0 {
		return errInitialization
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.checkOwnership(ctx) != nil || verifyEngineRecord(c.root, e.name, e.data, e.identity) != nil {
		return errInitialization
	}
	var record backupDispatchRecord
	if json.Unmarshal(e.data, &record) != nil || record.Schema != "HostPBMBackupDispatchV1" || record.ClaimSHA256 != c.Digest() || !record.Receipt.Dispatched || record.Receipt.Intent.Backup != backup || hostmongo.VerifyBackupCommandIntent(record.Receipt.Intent, desired) != nil {
		return errInitialization
	}
	return nil
}
