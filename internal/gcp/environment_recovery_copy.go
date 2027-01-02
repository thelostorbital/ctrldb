// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

var errRecoveryCopy = errors.New("recovery copy incomplete; preserve records and investigate; the lost environment's storage was only read")

// recoveryCopies is how many objects one recovery copies at a time. Each copy
// is one server-side call of a few seconds at live provider speed.
const recoveryCopies = 8

// environmentRecovery is the lost environment's backup a deployment starts
// from, once the reviewed objects are verified in this deployment's own home
// bucket.
type environmentRecovery struct {
	source provision.RecoverySource
	// copied is the digest of the verified copies' record.
	copied string
}

// copyRecoveryBackup copies the reviewed second-region objects of the lost
// environment into this deployment's new home bucket, where its host restores
// from them and where they stay as the first backups of its history. It runs
// after the protected backup storage is verified and before the host is
// enrolled. An ordinary deployment skips it.
func (r *approvedDeploymentPrerequisites) copyRecoveryBackup(ctx context.Context) (_ []byte, err error) {
	if r == nil || r.provider == nil || ctx == nil || ctx.Err() != nil {
		return nil, errRecoveryCopy
	}
	p := r.provider
	c := p.owner.store.read
	p.mu.Lock()
	ready := !p.failed && p.recovery == nil && p.phase == "backup-storage-verified" && p.backup != nil
	home := ""
	if ready {
		home = p.backup.buckets[BackupHome].Identity.Name
	}
	p.mu.Unlock()
	if !ready || home == "" {
		return nil, errRecoveryCopy
	}
	defer func() {
		if err != nil {
			p.mu.Lock()
			p.failed = true
			p.mu.Unlock()
			_ = p.owner.manager.Stop(context.Background())
		}
	}()
	fail := func(step int, cause error) ([]byte, error) {
		if cause == nil {
			cause = errRecoveryCopy
		}
		return nil, refusalError{errRecoveryCopy, refusalStage(fmt.Sprintf("recovery copy step %d", step), cause)}
	}
	source, recovering, err := p.plan.RecoverySource(c.clock().UTC())
	if err != nil || !recovering {
		return fail(1, err)
	}
	// The copies keep their names: the plan requires the same backup prefix.
	prefix := source.Prefix
	scope := p.owner.storage.gate.approval.Scope()
	if scope.Account != source.Account || scope.Project != source.Project || home == source.Bucket {
		return fail(2, nil)
	}
	// The approved review may be hours old. Only what is in the bucket now may
	// be copied, and only if it is exactly what was approved.
	fresh, objects, err := c.observeRecoverySource(ctx, RecoverySourceOptions{Account: source.Account, Project: source.Project, Bucket: source.Bucket, Prefix: source.Prefix, ReplicaSet: source.ReplicaSet}, source.Backup.Name, max(source.Backup.LastWriteSeconds, source.OplogSeconds))
	if err != nil {
		return fail(3, err)
	}
	fresh.CreatedAt, fresh.ValidUntil = source.CreatedAt, source.ValidUntil
	if fresh != source {
		return fail(4, errors.New("the second-region storage no longer matches the review"))
	}
	if existing, err := c.listRestoreObjects(ctx, scope.Account, scope.Project, home, prefix+"/"); err != nil || len(existing) != 0 {
		return fail(5, err)
	}
	directory := p.owner.storage.gate.journal.directory
	info, err := os.Lstat(directory.Path())
	if err != nil {
		return fail(6, nil)
	}
	journal := &deploymentWriteJournalFiles{directory: directory, directoryInfo: info, prefix: "deployment-recovery-copy-" + scope.OperationID, records: map[string]deploymentLockJournalFile{}}
	for _, kind := range []string{"intent", "result", "verified"} {
		if _, err := os.Lstat(journal.path(kind)); !errors.Is(err, os.ErrNotExist) {
			return fail(7, nil)
		}
	}
	owner, err := p.owner.binding.Observe(ctx)
	if err != nil {
		return fail(8, err)
	}
	if journal.write("intent", struct {
		Schema      string
		Source      provision.RecoverySource
		Objects     []provision.RecoveryObject
		Destination string
		Prefix      string
		Ownership   json.RawMessage
	}{"DeploymentRecoveryCopyIntentV1", source, objects, home, prefix, owner.JSON()}) != nil {
		return fail(9, nil)
	}
	copied, copyErr := copyRecoveryObjects(ctx, objects, func(ctx context.Context, o provision.RecoveryObject) (RestoreObject, error) {
		evidence, err := p.owner.binding.Observe(ctx)
		if err != nil || !evidence.FreshAt(c.clock().UTC()) || !p.owner.storage.gate.approval.ValidAt(c.clock().UTC()) {
			return RestoreObject{}, errRecoveryCopy
		}
		target := restoreStorageTarget{Account: scope.Account, Project: scope.Project, Kind: "copy", Bucket: source.Bucket, Prefix: source.Prefix + "/", Name: o.Name, Generation: o.Generation, Destination: home}
		_, done, err := c.copyRestoreObject(ctx, target)
		return done, err
	})
	// The record keeps every acknowledged copy, also of a stopped run.
	if journal.write("result", struct {
		Schema     string
		Copied     []RestoreObject
		Succeeded  bool
		FinishedAt time.Time
	}{"DeploymentRecoveryCopyResultV1", copied, copyErr == nil, c.clock().UTC()}) != nil || copyErr != nil {
		return fail(10, copyErr)
	}
	listed, err := c.listRestoreObjects(ctx, scope.Account, scope.Project, home, prefix+"/")
	if err != nil || !slices.Equal(listed, copied) {
		return fail(11, err)
	}
	owner, err = p.owner.binding.Observe(ctx)
	if err != nil || ctx.Err() != nil {
		return fail(12, err)
	}
	if journal.write("verified", struct {
		Schema    string
		Copied    []RestoreObject
		Ownership json.RawMessage
	}{"DeploymentRecoveryCopyVerifiedV1", listed, owner.JSON()}) != nil {
		return fail(13, nil)
	}
	raw := journal.data("verified")
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failed || p.recovery != nil || p.phase != "backup-storage-verified" {
		return fail(14, nil)
	}
	p.recovery = &environmentRecovery{source: source, copied: backupHash(raw)}
	return raw, nil
}

// copyRecoveryObjects copies every object once, recoveryCopies at a time, and
// returns the acknowledged copies in name order. The first failure stops
// further copies; nothing is retried.
func copyRecoveryObjects(ctx context.Context, objects []provision.RecoveryObject, one func(context.Context, provision.RecoveryObject) (RestoreObject, error)) ([]RestoreObject, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		mu      sync.Mutex
		next    int
		failure error
		copied  []RestoreObject
		wg      sync.WaitGroup
	)
	take := func() (provision.RecoveryObject, bool) {
		mu.Lock()
		defer mu.Unlock()
		if failure != nil || next >= len(objects) || ctx.Err() != nil {
			return provision.RecoveryObject{}, false
		}
		next++
		return objects[next-1], true
	}
	for range min(recoveryCopies, len(objects)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				o, ok := take()
				if !ok {
					return
				}
				done, err := one(ctx, o)
				if err == nil && (done.Name != o.Name || done.Size != o.Size || done.CRC32C != o.CRC32C) {
					err = errRecoveryCopy
				}
				mu.Lock()
				if err != nil {
					if failure == nil {
						failure = err
					}
					cancel()
				} else {
					copied = append(copied, done)
				}
				mu.Unlock()
				if err != nil {
					return
				}
			}
		}()
	}
	wg.Wait()
	slices.SortFunc(copied, func(a, b RestoreObject) int { return strings.Compare(a.Name, b.Name) })
	if failure == nil && len(copied) != len(objects) {
		failure = errRecoveryCopy
	}
	return copied, failure
}

// recoveryPermitMinimumRun is the least time a catalogue or account permit
// must leave the host: the rehearsed resync and two reads took about a minute
// on live targets, and the account step repeats its custody check for every
// change.
const recoveryPermitMinimumRun = 3 * time.Minute

// recoveryPermit renders the next recovery command. Each names the one
// reviewed backup and second; the copies it reads were verified before the
// host was enrolled and only this deployment's identities can write there.
func (e *environmentRecovery) permit(kind string, storage hostoperation.PBMStorageProtectionRequest, now time.Time, limits ...time.Time) (hostoperation.RestoreRehearsalPermit, bool) {
	p := hostoperation.RestoreRehearsalPermit{Schema: "HostRestoreRehearsalPermitV1", Kind: kind, Request: storage, BackupName: e.source.Backup.Name, SourceMember: e.source.Member, OplogSeconds: e.source.OplogSeconds, ObservedAt: now}
	p.ValidUntil = now.Add(hostoperation.RestorePermitLifetime(kind))
	for _, limit := range limits {
		if limit.Before(p.ValidUntil) {
			p.ValidUntil = limit
		}
	}
	return p, e.copied != "" && now.Before(p.ValidUntil)
}
