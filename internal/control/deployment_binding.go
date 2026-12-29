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
	// Snapshot is only a local scope gate. Usable observation evidence always
	// comes from a verified conditional renewal and exact provider readback,
	// which may be the actor's own automatic renewal of the snapshot record.
	if _, err := binding.Observe(ctx); err != nil {
		return nil, invalidBootstrapRecord("production ownership binding first observation")
	}
	manager.observeVerified(binding.advance)
	return binding, nil
}

// advance extends a live window with a renewal the actor verified on its own,
// such as an automatic heartbeat, under the same continuity rules as Observe:
// same scope and acquisition, a newer heartbeat sequence and observation, and
// a still-fresh window. It never revives a lost or lapsed window. It runs on
// the actor, so it takes no binding mutex and makes no requests.
func (b *DeploymentOwnership) advance(e OwnershipEvidence) {
	for {
		current := b.window.Load()
		if current == nil || current.evidence.digest == "" {
			return
		}
		now := b.clock().UTC()
		if !current.freshAt(now) || !e.FreshAt(now) || !e.observedAt.After(current.evidence.observedAt) ||
			e.handle.Record.Client == nil || current.evidence.handle.Record.Client == nil ||
			e.handle.Record.Client.HeartbeatSequence <= current.evidence.handle.Record.Client.HeartbeatSequence ||
			!matchesDeploymentScope(e.handle.Record, b.scope) || !sameDeploymentAcquisition(b.original.Record, e.handle.Record) {
			return
		}
		next := &deploymentOwnershipWindow{evidence: e, wallExpiry: time.Now().Add(e.ValidUntil().Sub(now)), changed: make(chan struct{})}
		if b.window.CompareAndSwap(current, next) {
			close(current.changed)
			return
		}
	}
}

// Newest returns the newest verified proof this binding holds while its
// continuity window is still fresh. It makes no actor or provider request and
// never revives a lapsed or lost window; the actor's verified renewals keep it
// current.
func (b *DeploymentOwnership) Newest() (OwnershipEvidence, bool) {
	if b == nil || b.clock == nil {
		return OwnershipEvidence{}, false
	}
	w := b.window.Load()
	if w == nil || w.evidence.digest == "" || !w.freshAt(b.clock().UTC()) {
		return OwnershipEvidence{}, false
	}
	return w.evidence, true
}

// windowFresh reports whether the published continuity window is fresh at a
// clock reading taken after loading it. The actor may publish a newer renewal
// at any moment; a clock read before that load would make the newer proof look
// not yet valid.
func (b *DeploymentOwnership) windowFresh() bool {
	w := b.window.Load()
	return w.freshAt(b.clock().UTC())
}

// newest adopts a renewal that advance published after b.last. The caller
// holds b.mu.
func (b *DeploymentOwnership) newest() {
	if w := b.window.Load(); w != nil && w.evidence.digest != "" && b.last.digest != "" && w.evidence.observedAt.After(b.last.observedAt) {
		b.last = w.evidence
	}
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
	// The caller's own cancellation says nothing about the lock, so it ends
	// only that call. Live attempt 151: the restore target closed its session
	// stream while a refresh was reading ownership; the cancelled read marked
	// the binding lost and the target's cleanup could then delete nothing.
	// Every later call still renews and verifies at the provider.
	cancelled := func() (OwnershipEvidence, error) {
		return OwnershipEvidence{}, invalidBootstrapRecord("ownership observation cancelled")
	}
	if ctx != nil && ctx.Err() != nil && !b.lost {
		return cancelled()
	}
	if b.lost || ctx == nil || b.manager == nil || b.clock == nil {
		return fail()
	}
	b.newest()
	started := b.clock().UTC()
	if started.IsZero() || (b.last.digest != "" && !b.windowFresh()) {
		return fail()
	}
	if previous != "" && b.last.digest != "" && b.last.digest != previous {
		return b.last, nil
	}
	evidence, err := b.manager.ObserveOwnership(ctx)
	now := b.clock().UTC()
	if ctx.Err() != nil {
		return cancelled()
	}
	if err != nil || now.Before(started) || !evidence.FreshAt(now) || !matchesDeploymentScope(evidence.handle.Record, b.scope) || !sameDeploymentAcquisition(b.original.Record, evidence.handle.Record) {
		return fail()
	}
	// The actor may have published this or a newer renewal while answering.
	b.newest()
	// A reused renewal returns the same evidence; it is still the newest
	// verified one, inside its own unexpired window.
	if b.last.digest != "" && evidence.digest == b.last.digest && b.windowFresh() {
		return b.last, nil
	}
	// A renewal verified after this answer is newer still; return it.
	if b.last.digest != "" && evidence.observedAt.Before(b.last.observedAt) && b.windowFresh() {
		return b.last, nil
	}
	if b.last.digest != "" && (!b.windowFresh() || !evidence.observedAt.After(b.last.observedAt) || evidence.handle.Record.Client.HeartbeatSequence <= b.last.handle.Record.Client.HeartbeatSequence) {
		return fail()
	}
	b.last = evidence
	b.publishWindow(evidence, now)
	return evidence, nil
}

// The actor validates EVERY renewal. Observations may span automatic heartbeats
// and never go back before the bound snapshot. The snapshot itself may be the
// actor's newest verified renewal, which the first observation then reuses
// (GitHub macOS run 48029888533: a timer renewal landed before the snapshot).
// Forward progress between observations is required against b.last and in
// advance, not here.
func sameDeploymentAcquisition(original, next LockRecordV2) bool {
	if original.Client == nil || next.Client == nil || next.Client.HeartbeatSequence < original.Client.HeartbeatSequence {
		return false
	}
	original.HeartbeatAt, next.HeartbeatAt = nil, nil
	original.LeaseUntil, next.LeaseUntil = nil, nil
	original.Client, next.Client = nil, nil
	original.CLIVersion, next.CLIVersion = "", ""
	original.RecordSHA256, next.RecordSHA256 = "", ""
	return equalCanonicalValue(original, next)
}
