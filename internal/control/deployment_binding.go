// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
)

// DeploymentOwnershipScope binds observations to the production operation's
// independently approved identity. These strings alone never establish approval.
type DeploymentOwnershipScope struct {
	Account, Project, Environment, OperationID, PlanSHA256, EnvelopeSHA256 string
}

// DeploymentOwnership preserves the original live actor/acquisition for host
// admission and refresh issuers. It proves cloud ownership only, not current
// credentials, permissions, approval, VM custody or authority to initialize.
// No saved record can reconstruct this handle. Any observed failure is terminal.
type DeploymentOwnership struct {
	window   atomic.Pointer[deploymentOwnershipWindow]
	mu       sync.Mutex
	manager  *OwnershipManager
	scope    DeploymentOwnershipScope
	original BootstrapLockHandleV2
	last     OwnershipEvidence
	clock    func() time.Time
	lost     bool
}

func BindDeploymentOwnership(ctx context.Context, manager *OwnershipManager, scope DeploymentOwnershipScope) (*DeploymentOwnership, error) {
	if manager == nil {
		return nil, invalidBootstrapRecord("production ownership binding")
	}
	return bindDeploymentOwnership(ctx, manager, scope, manager.clock)
}

func bindDeploymentOwnership(ctx context.Context, manager *OwnershipManager, scope DeploymentOwnershipScope, clock func() time.Time) (*DeploymentOwnership, error) {
	fail := func() (*DeploymentOwnership, error) {
		return nil, invalidBootstrapRecord("production ownership binding")
	}
	if ctx == nil || ctx.Err() != nil || manager == nil || clock == nil {
		return fail()
	}
	snapshot, _, mode, err := manager.Snapshot(ctx)
	if err != nil || mode != string(ownershipLockV2) || !validDeploymentLockHandle(snapshot) || !matchesDeploymentScope(snapshot.Record, scope) {
		return fail()
	}
	binding := &DeploymentOwnership{manager: manager, scope: scope, original: detachOwnershipHandle(snapshot), clock: clock}
	// Snapshot is only a local scope gate. Always obtain fresh conditional renewal
	// and exact provider readback before returning usable observation evidence.
	if _, err := binding.Observe(ctx); err != nil {
		return fail()
	}
	return binding, nil
}

func matchesDeploymentScope(r LockRecordV2, s DeploymentOwnershipScope) bool {
	return r.State == LockStateHeld && domain.DeploymentWorkflowID(r.WorkflowID) && r.Holder != nil && r.Holder.Impersonated == "" && s.Account != "" && r.Holder.Account == s.Account && r.Project == s.Project && r.Environment == s.Environment && r.OperationID == s.OperationID && r.PlanDocumentSHA256 == s.PlanSHA256 && r.EnvelopeSHA256 == s.EnvelopeSHA256
}

// Observe renews and independently reads the same actor's provider record. A
// caller must use evidence before its expiry, and observe continuously without
// a gap. Failed observations never release the remote lock or acquire another.
func (b *DeploymentOwnership) Observe(ctx context.Context) (OwnershipEvidence, error) {
	return b.observeAfter(ctx, "")
}

// A work monitor may consume a newer provider observation made by its callback.
// Public Observe asks the actor, which renews and reads the provider unless
// its newest verified renewal is recent enough to reuse.
func (b *DeploymentOwnership) observeAfter(ctx context.Context, previous string) (OwnershipEvidence, error) {
	if b == nil {
		return OwnershipEvidence{}, invalidBootstrapRecord("production ownership binding")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	fail := func() (OwnershipEvidence, error) {
		b.lost = true
		b.publishWindow(OwnershipEvidence{}, time.Time{})
		return OwnershipEvidence{}, invalidBootstrapRecord("production ownership continuity lost")
	}
	if b.lost || ctx == nil || ctx.Err() != nil || b.manager == nil || b.clock == nil {
		return fail()
	}
	started := b.clock().UTC()
	if started.IsZero() || (b.last.digest != "" && !b.window.Load().freshAt(started)) {
		return fail()
	}
	if previous != "" && b.last.digest != "" && b.last.digest != previous {
		return b.last, nil
	}
	evidence, err := b.manager.ObserveOwnership(ctx)
	now := b.clock().UTC()
	if err != nil || ctx.Err() != nil || now.Before(started) || !evidence.FreshAt(now) || !matchesDeploymentScope(evidence.handle.Record, b.scope) || !sameDeploymentAcquisition(b.original.Record, evidence.handle.Record) {
		return fail()
	}
	// A reused renewal returns the same evidence; it is still the newest
	// verified one, inside its own unexpired window.
	if b.last.digest != "" && evidence.digest == b.last.digest && b.window.Load().freshAt(now) {
		return b.last, nil
	}
	if b.last.digest != "" && (!b.window.Load().freshAt(now) || !evidence.observedAt.After(b.last.observedAt) || evidence.handle.Record.Client.HeartbeatSequence <= b.last.handle.Record.Client.HeartbeatSequence) {
		return fail()
	}
	b.last = evidence
	b.publishWindow(evidence, now)
	return evidence, nil
}

// The actor validates EVERY renewal. Observations may span automatic heartbeats,
// so require forward progress without assuming exactly one intervening renewal.
func sameDeploymentAcquisition(original, next LockRecordV2) bool {
	if original.Client == nil || next.Client == nil || next.Client.HeartbeatSequence <= original.Client.HeartbeatSequence {
		return false
	}
	original.HeartbeatAt, next.HeartbeatAt = nil, nil
	original.LeaseUntil, next.LeaseUntil = nil, nil
	original.Client, next.Client = nil, nil
	original.CLIVersion, next.CLIVersion = "", ""
	original.RecordSHA256, next.RecordSHA256 = "", ""
	return equalCanonicalValue(original, next)
}
