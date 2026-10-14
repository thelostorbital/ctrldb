// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

// The original factory result is mandatory. This gate cannot adopt a bucket,
// import creation custody or turn an approval file into an owned acquisition.
type approvedDeploymentLockGate struct {
	storage  approvedDeploymentStorage
	original controlBucketSubmission
}

func newApprovedDeploymentLockStore(s approvedDeploymentStorage, runtime sdkRuntime) (*deploymentLockStore, *approvedDeploymentLockGate, error) {
	if s.gate == nil || s.gate.read == nil || !runtime.matches(s.gate.read.boundary) || len(s.JSON()) == 0 {
		return nil, nil, errDeploymentLockInsert
	}
	g := s.gate
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.failed || !g.approval.ValidAt(g.read.clock().UTC()) || !g.journal.unchanged() {
		return nil, nil, errDeploymentLockInsert
	}
	record, ok := g.journal.records["creation"]
	if !ok || !bytes.Equal(record.data, s.JSON()) {
		return nil, nil, errDeploymentLockInsert
	}
	original, err := controlSubmissionFromCreation(s.JSON(), g.approval, g.read.clock().UTC())
	if err != nil {
		return nil, nil, errDeploymentLockInsert
	}
	gate := &approvedDeploymentLockGate{storage: s, original: original}
	store, err := newDeploymentLockStore(g.read, runtime, g.approval, g.journal.directory, gate)
	if err != nil {
		return nil, nil, err
	}
	store.refreshes = true
	return store, gate, nil
}

// Maintaining a verified live lease is not new spending authority. Original
// quote deadlines remain in the durable review. Acquisition requires current
// prices; heartbeat-only maintenance can outlive those quotes while approval,
// original bucket, guard, permissions and this exact acquisition remain valid.
// Resource mutations must establish their own current admission independently.
func (g *approvedDeploymentLockGate) RevalidateLockStore(ctx context.Context, a control.DeploymentApproval, owned *control.BootstrapLockHandleV2, next *control.LockRecordV2) (deploymentControlAccess, []byte, time.Time, error) {
	if g == nil || g.storage.gate == nil {
		return deploymentControlAccess{}, nil, time.Time{}, errDeploymentLockInsert
	}
	base := g.storage.gate
	base.mu.Lock()
	defer base.mu.Unlock()
	fail := func() (deploymentControlAccess, []byte, time.Time, error) {
		base.failed = true
		return deploymentControlAccess{}, nil, time.Time{}, errDeploymentLockInsert
	}
	if base.failed || ctx == nil || ctx.Err() != nil || !bytes.Equal(a.JSON(), base.approval.JSON()) {
		return fail()
	}
	at := base.read.clock().UTC()
	if at.Before(base.last) || !a.ValidAt(at) || !base.journal.unchanged() {
		return fail()
	}
	// Release follows only closure's durable terminal intent for this operation.
	if !leaseTransitionAdmitted(base.journal, a.Scope().OperationID, owned, next) {
		return fail()
	}
	until := a.ValidUntil()
	stage := "lease-maintenance"
	if next != nil && next.State == control.LockStateReleased {
		stage = "lease-release"
	}
	if owned == nil {
		if !base.current(ctx, a) {
			return fail()
		}
		until = base.until
		stage = "lease-acquisition"
	} else {
		if !deploymentLiveLockMatchesApproval(owned.Record, a, at) || owned.Record.State != control.LockStateHeld || owned.Descriptor.Generation == 0 {
			return fail()
		}
		parsed, err := control.ParseLockRecordV2(owned.Bytes)
		encoded, _ := json.Marshal(owned.Record)
		original, _ := json.Marshal(parsed)
		if err != nil || !bytes.Equal(encoded, original) {
			return fail()
		}
		if owned.Record.LeaseUntil.Before(until) {
			until = *owned.Record.LeaseUntil
		}
	}
	// The constructor decoded the original controller-issued creation record.
	// The journal check above still re-reads its exact bytes and file identity on
	// every call. Reuse only that historical descriptor; credentials, bucket,
	// guard and permissions are freshly observed, never cached.
	// Right after the control bucket is created, IAM evaluation of it can lag
	// (live 2026-10-14: refused 28 s after creation, granted a minute later).
	// Acquisition, which has written nothing yet, re-reads a few times;
	// maintenance and release observe once.
	attempts := 1
	if owned == nil {
		attempts = acquisitionAccessAttempts
	}
	var access deploymentControlAccess
	var err error
	for i := 0; i < attempts; i++ {
		if i > 0 && waitAcquisitionAccess(ctx, acquisitionAccessRetryDelay) != nil {
			break
		}
		access, err = base.read.observeDeploymentControlAccessWithGuard(withFreshReads(ctx), a, g.original.original, &base.guard)
		if err == nil {
			break
		}
	}
	finished := base.read.clock().UTC()
	if err != nil || ctx.Err() != nil || finished.Before(at) || !finished.Before(until) || !a.ValidAt(finished) || !base.journal.unchanged() || access.projectNumber != g.original.projectNumber || !access.guardedFor(a, g.original.original, base.guard, finished) {
		return fail()
	}
	if access.validUntil.Before(until) {
		until = access.validUntil
	}
	base.last = finished
	receipt, until, err := base.receipt(stage, until)
	if err != nil {
		return fail()
	}
	return access, receipt, until, nil
}

// acquisitionAccessAttempts and acquisitionAccessRetryDelay bound the
// read-only re-observation of control access before acquisition.
var (
	acquisitionAccessAttempts   = 4
	acquisitionAccessRetryDelay = 15 * time.Second
)

func waitAcquisitionAccess(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// leaseTransitionAdmitted admits acquisition and held renewals. A release is
// admitted only for the owned held acquisition, after closure durably recorded
// its terminal intent for this operation in the gate's own journal: closure
// writes it only after re-reading the original VM dependencies twice with
// every journal unchanged. Any other state is refused.
func leaseTransitionAdmitted(journal *deploymentWriteJournalFiles, operation string, owned *control.BootstrapLockHandleV2, next *control.LockRecordV2) bool {
	if next == nil || next.State == control.LockStateHeld {
		return true
	}
	if journal == nil || next.State != control.LockStateReleased || owned == nil || owned.Record.State != control.LockStateHeld {
		return false
	}
	record, ok := journal.records["deployment-terminal-intent"]
	var intent struct{ Schema, OperationID string }
	return ok && json.Unmarshal(record.data, &intent) == nil && intent.Schema == "DeploymentTerminalIntentV1" && intent.OperationID == operation
}

func (g *approvedDeploymentLockGate) RevalidateDeploymentOwnership(ctx context.Context, a control.DeploymentApproval) ([]byte, time.Time, error) {
	_, receipt, until, err := g.RevalidateLockStore(ctx, a, nil, nil)
	return receipt, until, err
}

var _ deploymentLockStoreGate = (*approvedDeploymentLockGate)(nil)
var _ control.DeploymentOwnershipRevalidator = (*approvedDeploymentLockGate)(nil)

// Continue from original storage custody into one live actor. A failed binding
// stops renewal but preserves the remote held lock for investigation.
type approvedDeploymentOwnership struct {
	storage approvedDeploymentStorage
	store   *deploymentLockStore
	manager *control.OwnershipManager
	binding *control.DeploymentOwnership
}

func acquireApprovedStorageOwnership(ctx context.Context, s approvedDeploymentStorage, runtime sdkRuntime, holder control.BootstrapHolderV1, version string) (*approvedDeploymentOwnership, error) {
	if s.gate == nil {
		return nil, errDeploymentLockInsert
	}
	if _, err := s.gate.refreshPrices(ctx, s.gate.approval, false); err != nil {
		return nil, err
	}
	store, gate, err := newApprovedDeploymentLockStore(s, runtime)
	if err != nil {
		return nil, err
	}
	base := s.gate
	manager, err := control.AcquireApprovedDeploymentOwnership(control.DeploymentAcquisitionOptions{
		Context: ctx, Approval: base.approval, Holder: holder, Directory: base.journal.directory,
		Store: store, Revalidator: gate, CLIVersion: version, Clock: base.read.clock,
	})
	if err != nil {
		return nil, err
	}
	binding, err := control.BindDeploymentOwnership(ctx, manager, base.approval.Scope())
	if err != nil {
		_ = manager.Stop(context.Background())
		return nil, err
	}
	return &approvedDeploymentOwnership{s, store, manager, binding}, nil
}
