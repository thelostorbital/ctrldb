// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// A concrete production gate must prove original creation custody, unchanged
// bucket protection against replacement, current permissions, full deployment
// spending/cleanup admission, and (for release) terminal records/quiescence of
// this exact owned acquisition. For initial PrepareAcquisition, next is a draft:
// only its acquisition/heartbeat/lease timestamps and self-hash can be finalized
// afterward. Renewal preparation may finalize only heartbeat/lease timestamps
// and self-hash, under the original live lease. All semantic fields and the
// gate's original deadline remain bound.
// A receipt is forensic, never authority itself.
// No production constructor is exported until that gate is implemented.
type deploymentLockStoreGate interface {
	RevalidateLockStore(context.Context, control.DeploymentApproval, *control.BootstrapLockHandleV2, *control.LockRecordV2) (deploymentControlAccess, []byte, time.Time, error)
}

// The error string stays sanitized. If local persistence failed, the caller
// can still recover original provider bytes from this in-memory error. Those
// bytes are forensic evidence, never authority to retry or adopt a lock.
type deploymentLockWriteFailure struct{ response []byte }

func (e *deploymentLockWriteFailure) Error() string            { return errDeploymentLockInsert.Error() }
func (e *deploymentLockWriteFailure) Unwrap() error            { return errDeploymentLockInsert }
func (e *deploymentLockWriteFailure) OriginalResponse() []byte { return bytes.Clone(e.response) }

// Debug formatting must not expose the retained provider bytes. Access to
// investigation evidence is explicit through OriginalResponse only.
func (e *deploymentLockWriteFailure) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, e.Error())
}

type deploymentLockStore struct {
	mu          sync.Mutex
	read        *ReadClient
	approval    control.DeploymentApproval
	directory   control.StateDirectory
	gate        deploymentLockStoreGate
	original    control.BucketDescriptor
	guardSHA256 string
	owned       *control.BootstrapLockHandleV2
	// closing is the failed apply's held lock that a reviewed close may
	// release once closableAt has passed (its lease ended plus the margin).
	// It never makes this store an owner and admits no renewal.
	closing    *control.BootstrapLockHandleV2
	closableAt time.Time
	// ownedAccess is the guarded custody evidence of the write that produced
	// owned, valid until ownedUntil; an immediate readback of that write reads
	// the object again inside it instead of repeating the whole revalidation.
	ownedAccess deploymentControlAccess
	ownedUntil  time.Time
	// custodyUntil and custodyReceipt keep the newest verified write's full
	// custody evidence for reuse within its own validity (owner decision
	// 2026-10-12: reuse checks made in the last five minutes).
	custodyUntil   time.Time
	custodyReceipt []byte
	// verifiedAt is when exact readback of the current owned record finished.
	verifiedAt       time.Time
	last             time.Time
	prepared         *deploymentLockPreparation
	failed, released bool
	// refreshes enables the background custody refresh; refreshing is set
	// while one renews the custody evidence outside s.mu.
	refreshes, refreshing bool
	refreshDone           chan struct{}
	// refreshFailure is the fixed local reason the last custody refresh
	// installed no evidence ("" after success). Never provider text.
	refreshFailure string
	// writeRefusal is the fixed name of the first write step that refused
	// (never provider text); acquisition reports it with its error.
	writeRefusal string
	// life bounds the background custody refresh. A write that leaves the
	// store released or failed cancels it and waits for the refresh to end,
	// so no provider call outlives the store's ownership.
	life context.Context
	halt context.CancelFunc
	// abandonRefresh ends only the running background custody refresh; nil
	// while none runs.
	abandonRefresh context.CancelCauseFunc
}

// errCustodyRefreshAbandoned ends a background custody refresh that a release
// no longer needs: a release runs its own full gate.
var errCustodyRefreshAbandoned = errors.New("custody refresh abandoned by release")

// abandonedCustodyRefresh reports whether the lock store itself ended this
// read-only gate call. It says nothing about the lock or access to it, so the
// gate returns an error without refusing later calls.
func abandonedCustodyRefresh(ctx context.Context) bool {
	return ctx != nil && errors.Is(context.Cause(ctx), errCustodyRefreshAbandoned)
}

func newDeploymentLockStore(c *ReadClient, a control.DeploymentApproval, directory control.StateDirectory, gate deploymentLockStoreGate) (*deploymentLockStore, error) {
	if c == nil || c.clock == nil || gate == nil || !a.ValidAt(c.clock().UTC()) {
		return nil, errDeploymentLockInsert
	}
	if _, err := control.NewStateDirectory(directory.Path()); err != nil {
		return nil, errDeploymentLockInsert
	}
	detached, err := control.ParseDeploymentApproval(a.JSON())
	if err != nil {
		return nil, errDeploymentLockInsert
	}
	life, halt := context.WithCancel(context.Background())
	return &deploymentLockStore{read: c, approval: detached, directory: directory, gate: gate, last: c.clock().UTC(), life: life, halt: halt}, nil
}

func cloneDeploymentLockHandle(v control.BootstrapLockHandleV2) control.BootstrapLockHandleV2 {
	r, err := control.ParseLockRecordV2(v.Bytes)
	if err != nil {
		return control.BootstrapLockHandleV2{}
	}
	v.Record = r
	v.Bytes = bytes.Clone(v.Bytes)
	return v
}

// observe requires the gate's original deletion-guard binding even when its
// bucket/permission observation is otherwise fresh. Read-only unguarded evidence
// cannot be upgraded to lock-write authority by a gate implementation.
// It refreshes the caller's complete gate and then independently verifies
// provider state. Failed admission/readback permanently poisons this instance.
func (s *deploymentLockStore) observe(ctx context.Context, next *control.LockRecordV2) (deploymentLockObservation, deploymentControlAccess, []byte, time.Time, error) {
	fail := func() (deploymentLockObservation, deploymentControlAccess, []byte, time.Time, error) {
		s.failed = true
		return deploymentLockObservation{}, deploymentControlAccess{}, nil, time.Time{}, errDeploymentLockInsert
	}
	if s.failed || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	// The full gate re-proves custody, so none of its identity, guard or
	// permission reads may be reused from earlier in the operation.
	ctx = withFreshReads(ctx)
	at := s.read.clock().UTC()
	if at.Before(s.last) || !s.approval.ValidAt(at) {
		return fail()
	}
	s.last = at
	var owned *control.BootstrapLockHandleV2
	if s.owned != nil {
		v := cloneDeploymentLockHandle(*s.owned)
		owned = &v
	}
	var proposed *control.LockRecordV2
	if next != nil {
		_, raw, err := control.SealLockRecordV2(*next)
		if err != nil {
			return fail()
		}
		v, err := control.ParseLockRecordV2(raw)
		if err != nil {
			return fail()
		}
		proposed = &v
	}
	gateCtx, cancel := context.WithTimeout(ctx, s.approval.ValidUntil().Sub(at))
	defer cancel()
	access, receipt, until, err := s.gate.RevalidateLockStore(gateCtx, s.approval, owned, proposed)
	receipt = bytes.Clone(receipt)
	access.document = bytes.Clone(access.document)
	access.guard.Original = bytes.Clone(access.guard.Original)
	now := s.read.clock().UTC()
	if err != nil || gateCtx.Err() != nil || now.Before(at) || !s.approval.ValidAt(now) || !access.guardedFor(s.approval, access.original, access.guard, now) || !iamValidUTC(until) || !now.Before(until) || len(receipt) == 0 || len(receipt) > 128<<10 || !json.Valid(receipt) {
		return fail()
	}
	if access.validUntil.Before(until) {
		until = access.validUntil
	}
	if s.approval.ValidUntil().Before(until) {
		until = s.approval.ValidUntil()
	}
	if s.original.Generation != 0 && (s.original != access.original || s.guardSHA256 != access.guardSHA256) {
		return fail()
	}
	s.original = access.original
	s.guardSHA256 = access.guardSHA256
	callCtx, done := context.WithTimeout(ctx, until.Sub(now))
	defer done()
	observation, err := s.read.observeDeploymentLock(callCtx, s.approval, access)
	finished := s.read.clock().UTC()
	if err != nil || callCtx.Err() != nil || finished.Before(now) || !finished.Before(until) || !observation.freshFor(s.approval, s.original, finished) {
		return fail()
	}
	if observation.validUntil.Before(until) {
		until = observation.validUntil
	}
	s.last = finished
	return observation, access, bytes.Clone(receipt), until, nil
}

// deploymentLockReadbackReuse bounds how long after a verified write its
// custody evidence may serve a readback without a full gate revalidation.
const deploymentLockReadbackReuse = 30 * time.Second

// custodyMargin is the custody evidence left (60% of the evidence lifetime,
// 180 s of the live five minutes) at which a background full gate starts to
// renew it; that gate takes up to about 80 s at 3 s per provider call and
// must finish above the floor. custodyFloor (a quarter, 75 s live) is the
// least a reused observation may have left: a policy create's own
// inspection, write and exact readback are bounded by it.
func (s *deploymentLockStore) custodyMargin() time.Duration {
	return s.custodyLifetime() * 3 / 5
}

func (s *deploymentLockStore) custodyFloor() time.Duration {
	return s.custodyLifetime() / 4
}

// custodyLifetime is the longest any installed custody can last: the evidence
// lifetime, capped by the lock lease, because every write and refresh clamps
// custody to the held lease. Since evidence lives ten minutes (D7, 3 Dec
// 2026) and a lease five, thresholds taken from the evidence lifetime alone
// (margin 6 min, floor 2.5 min) exceed or halve what custody can ever have
// left: every observation started another full gate and the preparation's
// fast path never applied.
func (s *deploymentLockStore) custodyLifetime() time.Duration {
	return min(s.read.evidenceTTL, control.EnvironmentLockLease)
}

// reusesCustody reports whether an owned observation at may read only the
// lock object inside the newest custody evidence, which must keep at least
// the floor. Inside the margin it starts a background full gate that renews
// the evidence outside s.mu: a full gate inside a renewal or a policy create
// held the lock store long enough at live latency to let the ownership proof
// expire (2026-10-13). The caller holds s.mu.
func (s *deploymentLockStore) reusesCustody(ctx context.Context, at time.Time) bool {
	if s.owned == nil || s.failed || s.released || ctx == nil || ctx.Err() != nil || at.Before(s.last) || !at.Add(s.custodyFloor()).Before(s.custodyUntil) || !s.approval.ValidAt(at) || !s.ownedAccess.guardedFor(s.approval, s.original, s.ownedAccess.guard, at) {
		return false
	}
	if s.refreshes && !at.Add(s.custodyMargin()).Before(s.custodyUntil) && !s.refreshing {
		s.refreshing = true
		s.refreshDone = make(chan struct{})
		go s.refreshCustody()
	}
	return true
}

// refreshCustody runs the full gate without s.mu, then, under s.mu, reads
// the lock object inside the new evidence and installs it as the custody of
// the current owned record. Renewals of the same acquisition may happen
// meanwhile (the gate takes longer than one renewal interval at live
// latency); its evidence covers credentials, guard, bucket and permissions,
// not a lock generation, and the lease bound of the older record is the
// earlier one. A lock that differs from the current owned record is lost;
// any other failure leaves the old custody to expire, so the next
// observation at the floor runs the full gate itself.
func (s *deploymentLockStore) refreshCustody() {
	reason := "not started"
	defer func() {
		s.mu.Lock()
		s.refreshing = false
		s.abandonRefresh = nil
		s.refreshFailure = reason
		if s.refreshDone != nil {
			close(s.refreshDone)
			s.refreshDone = nil
		}
		s.mu.Unlock()
	}()
	s.mu.Lock()
	if s.failed || s.released || s.owned == nil || s.life.Err() != nil {
		s.mu.Unlock()
		reason = "lock not owned"
		return
	}
	owned := cloneDeploymentLockHandle(*s.owned)
	original, guard := s.original, s.guardSHA256
	running, abandon := context.WithCancelCause(s.life)
	defer abandon(nil)
	s.abandonRefresh = abandon
	s.mu.Unlock()
	start := s.read.clock().UTC()
	// A refresh is a complete fresh proof: the full gate re-proves credentials,
	// guard, bucket and permissions, and the exact current lock object is then
	// read inside that new evidence. It does not depend on the old custody, so
	// it is bounded by the approval and the held lease rather than by the old
	// custody's remaining time. Bounding it by the old custody made a refresh
	// that began close to expiry (for example after a long price validation)
	// time out deterministically, and an already expired custody could never
	// be renewed, stopping the router cost admission (attempt42, 2026-10-17).
	deadline := s.approval.ValidUntil()
	if owned.Record.State != control.LockStateHeld || owned.Record.LeaseUntil == nil {
		reason = "lock not held"
		return
	}
	if owned.Record.LeaseUntil.Before(deadline) {
		deadline = *owned.Record.LeaseUntil
	}
	if !s.approval.ValidAt(start) || !start.Before(deadline) {
		reason = "approval or lease expired"
		return
	}
	ctx, cancel := context.WithTimeout(withFreshReads(running), deadline.Sub(start))
	defer cancel()
	access, receipt, accessUntil, err := s.gate.RevalidateLockStore(ctx, s.approval, &owned, nil)
	now := s.read.clock().UTC()
	if abandonedCustodyRefresh(ctx) {
		reason = "abandoned by release"
		return
	}
	if err != nil || ctx.Err() != nil {
		reason = "full gate"
		if ctx.Err() != nil {
			reason = "full gate deadline"
		}
		return
	}
	if access.original != original || access.guardSHA256 != guard || !access.guardedFor(s.approval, access.original, access.guard, now) || !iamValidUTC(accessUntil) || !now.Before(accessUntil) || len(receipt) == 0 || len(receipt) > 128<<10 || !json.Valid(receipt) {
		reason = "full gate evidence"
		return
	}
	if access.validUntil.Before(accessUntil) {
		accessUntil = access.validUntil
	}
	if s.approval.ValidUntil().Before(accessUntil) {
		accessUntil = s.approval.ValidUntil()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed || s.released || s.owned == nil || s.owned.Record.AcquisitionID != owned.Record.AcquisitionID {
		reason = "ownership changed"
		return
	}
	current := cloneDeploymentLockHandle(*s.owned)
	scope := s.approval.Scope()
	at := s.read.clock().UTC()
	fresh := func() bool {
		now := s.read.clock().UTC()
		return ctx.Err() == nil && !now.Before(at) && now.Before(accessUntil) && access.freshFor(s.approval, s.original, now)
	}
	object, err := s.read.readDeploymentLockObject(ctx, s.approval, access, commandContext{account: scope.Account, project: scope.Project, projectNumber: access.projectNumber}, s.original.Identity.Name, fresh)
	if err != nil {
		reason = "lock read"
		return
	}
	if !object.exists || object.handle.Descriptor != current.Descriptor || !bytes.Equal(object.handle.Bytes, current.Bytes) {
		s.failed = true
		reason = "lock replaced"
		return
	}
	finished := s.read.clock().UTC()
	if !finished.Before(accessUntil) || finished.Before(s.last) {
		reason = "evidence expired before install"
		return
	}
	s.last = finished
	// The refresh just read the exact current generation and bytes inside
	// fresh custody. Let an observer waiting behind this read consume it
	// within the existing duplicate window, instead of repeating the same
	// read after the original write's duplicate window elapsed.
	s.verifiedAt = finished
	// Custody is bounded by the lease of the record this refresh started from
	// (evidence lives 10 minutes, a lease 5). A renewal that finished during the
	// refresh already installed custody to its later lease; keep it rather than
	// shortening custody to this refresh's earlier bound.
	if accessUntil.After(s.custodyUntil) {
		s.ownedAccess, s.custodyUntil, s.custodyReceipt = access, accessUntil, bytes.Clone(receipt)
	}
	reason = ""
}

// preparePolicyCustody waits for full admission outside the policy critical
// section, allowing the ownership actor to renew while provider reads run.
// A failed refresh cannot authorize a write with the old custody evidence.
func (s *deploymentLockStore) preparePolicyCustody(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil {
		return errDeploymentLockInsert
	}
	s.mu.Lock()
	at := s.read.clock().UTC()
	if s.failed || s.released || s.owned == nil || !s.approval.ValidAt(at) || at.Before(s.last) {
		s.mu.Unlock()
		return errDeploymentLockInsert
	}
	if at.Add(s.custodyMargin()).Before(s.custodyUntil) {
		s.mu.Unlock()
		return nil
	}
	if !s.refreshing {
		s.refreshing = true
		s.refreshDone = make(chan struct{})
		go s.refreshCustody()
	}
	done := s.refreshDone
	s.mu.Unlock()
	select {
	case <-ctx.Done():
		return errDeploymentLockInsert
	case <-done:
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	at = s.read.clock().UTC()
	if ctx.Err() != nil {
		return custodyRefreshError{"caller canceled"}
	}
	// The refresh succeeded when it recorded no failure. Custody bounded by the
	// held lease cannot move past the bound it already had, so success, not an
	// extension, is what this waits for; the custody must still keep the floor.
	if s.refreshFailure != "" {
		return custodyRefreshError{s.refreshFailure}
	}
	if !s.reusesCustody(ctx, at) {
		return custodyRefreshError{"refreshed custody not reusable"}
	}
	return nil
}

// custodyRefreshError carries only a fixed local reason for diagnostics; it
// unwraps to the sanitized lock-store error and never includes provider text.
type custodyRefreshError struct{ reason string }

func (e custodyRefreshError) Error() string { return errDeploymentLockInsert.Error() }
func (e custodyRefreshError) Unwrap() error { return errDeploymentLockInsert }

// DiagnosticReason is the fixed reason, one of custodyRefreshReasons, for
// callers that report which check refused.
func (e custodyRefreshError) DiagnosticReason() string { return e.reason }

// custodyRefreshReasons lists every reason custodyRefreshError may carry.
var custodyRefreshReasons = []string{"caller canceled", "refreshed custody not reusable", "not started", "lock not owned", "lock not held", "approval or lease expired", "full gate", "full gate deadline", "full gate evidence", "ownership changed", "lock read", "lock replaced", "evidence expired before install", "abandoned by release"}

func (s *deploymentLockStore) ReadExact(ctx context.Context) (control.BootstrapLockHandleV2, error) {
	if s == nil {
		return control.BootstrapLockHandleV2{}, errDeploymentLockInsert
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.prepared != nil {
		s.prepared = nil
		s.failed = true
		return control.BootstrapLockHandleV2{}, errDeploymentLockInsert
	}
	if s.owned != nil && !s.failed && ctx != nil && ctx.Err() == nil {
		// The current record was just read back exactly by a write or
		// custody refresh; an immediate observer reuses that readback.
		if at := s.read.clock().UTC(); !at.Before(s.last) && !s.verifiedAt.IsZero() && at.Sub(s.verifiedAt) < readDedupWindow && at.Before(s.ownedUntil) {
			return cloneDeploymentLockHandle(*s.owned), nil
		}
	}
	// An independent reread uses the custody deadline and its minimum margin,
	// not the short window for reusing a completed write's readback. Starting
	// near that reuse deadline otherwise truncates a valid provider read.
	observed, _, _, _, err := s.observeReusing(ctx, nil)
	if err != nil {
		return control.BootstrapLockHandleV2{}, err
	}
	if !observed.exists {
		if s.owned != nil {
			s.failed = true
			return control.BootstrapLockHandleV2{}, errDeploymentLockInsert
		}
		return control.BootstrapLockHandleV2{}, control.ErrObjectNotFound
	}
	if s.owned != nil && (observed.handle.Descriptor != s.owned.Descriptor || !bytes.Equal(observed.handle.Bytes, s.owned.Bytes)) {
		s.failed = true
		return control.BootstrapLockHandleV2{}, errDeploymentLockInsert
	}
	return cloneDeploymentLockHandle(observed.handle), nil
}

func (s *deploymentLockStore) CreateHeld(ctx context.Context, next control.LockRecordV2) (control.BootstrapLockHandleV2, error) {
	return s.write(ctx, 0, next)
}
func (s *deploymentLockStore) CompareAndSwap(ctx context.Context, generation uint64, next control.LockRecordV2) (control.BootstrapLockHandleV2, error) {
	if generation == 0 {
		return control.BootstrapLockHandleV2{}, errDeploymentLockInsert
	}
	return s.write(ctx, generation, next)
}

func (s *deploymentLockStore) write(ctx context.Context, generation uint64, next control.LockRecordV2) (control.BootstrapLockHandleV2, error) {
	if s == nil {
		return control.BootstrapLockHandleV2{}, errDeploymentLockInsert
	}
	s.mu.Lock()
	handle, err := s.writeLocked(ctx, generation, next)
	// A released or failed store installs no further custody: stop its
	// background refresh and wait for it outside s.mu (the refresh takes s.mu
	// to finish), so its provider calls end before the release returns.
	var refresh chan struct{}
	if s.released || s.failed {
		s.halt()
		refresh = s.refreshDone
	}
	s.mu.Unlock()
	if refresh != nil {
		<-refresh
	}
	return handle, err
}

// StopBackground cancels the background custody refresh and waits for it to
// end. The ownership actor calls it when it stops for any reason (release,
// Stop, a fatal renewal, a cancelled operation), so a refresh cannot outlive
// local ownership maintenance when no lock write ended the store: a failed
// PrepareRenewal or ReadExact, or a Stop without release, never reaches
// write. Like write, it waits outside s.mu, which the refresh takes to finish.
// A refresh requested afterwards returns at once without calling the gate.
func (s *deploymentLockStore) StopBackground() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.halt()
	refresh := s.refreshDone
	s.mu.Unlock()
	if refresh != nil {
		<-refresh
	}
}

// writeLocked performs one lock write; the caller holds s.mu.
func (s *deploymentLockStore) writeLocked(ctx context.Context, generation uint64, next control.LockRecordV2) (control.BootstrapLockHandleV2, error) {
	fail := func(stage string) (control.BootstrapLockHandleV2, error) {
		s.failed = true
		s.prepared = nil
		s.noteWriteRefusal(stage)
		return control.BootstrapLockHandleV2{}, errDeploymentLockInsert
	}
	if s.prepared != nil {
		if ctx == nil || s.prepared.parent == nil {
			return fail("preparation")
		}
		parent := s.prepared.parent
		combined, cancel := context.WithCancel(ctx)
		stop := context.AfterFunc(parent, cancel)
		defer stop()
		defer cancel()
		if parent.Err() != nil {
			cancel()
		}
		ctx = combined
	}
	if s.released {
		return fail("already released")
	}
	// Seal a detached value; invalid caller records never reach provider I/O.
	var err error
	_, raw, err := control.SealLockRecordV2(next)
	if err != nil {
		return fail("record seal")
	}
	next, err = control.ParseLockRecordV2(raw)
	if err != nil || !deploymentLockMatchesApproval(next, s.approval, s.read.clock().UTC()) {
		return fail("record approval")
	}
	if next.State == control.LockStateReleased && s.abandonRefresh != nil {
		// The gate serves one call at a time; do not wait for a refresh.
		s.abandonRefresh(errCustodyRefreshAbandoned)
	}
	observation, access, admission, until, err := s.observeWrite(ctx, generation, next)
	if err != nil {
		return fail(refusalStage("pre-write observation", err))
	}
	if s.owned != nil && (!observation.exists || observation.handle.Descriptor != s.owned.Descriptor || !bytes.Equal(observation.handle.Bytes, s.owned.Bytes)) {
		return fail("owned record changed")
	}
	// A known stale precondition rejected before dispatch does not lose a
	// still-verified acquisition. Ambiguous dispatched writes do poison it.
	if (observation.exists && generation != observation.handle.Descriptor.Generation) || (!observation.exists && generation != 0) {
		return control.BootstrapLockHandleV2{}, control.ErrPreconditionFailed
	}
	at := s.read.clock().UTC()
	switch {
	case at.Before(s.last) || !at.Before(until):
		return fail("pre-write evidence expired")
	case !deploymentLockMatchesApproval(next, s.approval, at) || !s.transition(observation, generation, next, at):
		return fail("transition")
	}
	if s.owned != nil && s.owned.Record.LeaseUntil.Before(until) {
		until = *s.owned.Record.LeaseUntil
	}
	if next.State == control.LockStateHeld && next.LeaseUntil.Before(until) {
		until = *next.LeaseUntil
	}
	name, err := control.LockObjectName(next.Environment)
	if err != nil {
		return fail("object name")
	}
	target := sdkDeploymentLockInsertTarget{Account: s.approval.Scope().Account, Project: next.Project, Bucket: s.original.Identity.Name, Object: name.String(), ExpectedGeneration: generation, Content: raw}
	journal, err := prepareDeploymentLockWriteJournal(s.directory, target, at, until)
	if err != nil {
		return fail("write intent")
	}
	// Bind the gate's receipt and original baseline to the already durable intent.
	// These are forensic records, not serialized admission capabilities.
	if journal.write("admission", struct {
		Schema                string
		Approval, Observation json.RawMessage
		Evidence              []byte
		ValidUntil            time.Time
	}{"DeploymentLockAdmissionV1", s.approval.JSON(), observation.document, admission, until}) != nil {
		return fail("admission record")
	}
	response, _, err := journal.execute(ctx, s.read, s.read.clock)
	submittedFailure := func(stage string) (control.BootstrapLockHandleV2, error) {
		s.failed = true
		s.noteWriteRefusal(stage)
		return control.BootstrapLockHandleV2{}, &deploymentLockWriteFailure{response: bytes.Clone(response)}
	}
	if err != nil {
		return submittedFailure("dispatch > " + journal.executeRefusal())
	}
	verified, err := journal.verifyReadback(ctx, s.read)
	checked := s.read.clock().UTC()
	switch {
	case err != nil:
		return submittedFailure("readback")
	case ctx.Err() != nil || checked.Before(at) || !checked.Before(until):
		return submittedFailure("readback expired")
	case !bytes.Equal(verified.Bytes, raw):
		return submittedFailure("readback mismatch")
	}
	// Object-generation checks cannot replace the original bucket check. Read
	// the current record again inside unchanged original bucket observations,
	// or, while this write reused the newest custody evidence, read only the
	// lock object inside it.
	postCtx, cancel := context.WithTimeout(ctx, until.Sub(checked))
	var post deploymentLockObservation
	var postErr error
	if s.owned != nil && checked.Before(s.custodyUntil) && access.document != nil && bytes.Equal(access.document, s.ownedAccess.document) {
		scope := s.approval.Scope()
		fresh := func() bool {
			now := s.read.clock().UTC()
			return postCtx.Err() == nil && !now.Before(checked) && now.Before(until) && access.freshFor(s.approval, s.original, now)
		}
		object, err := s.read.readDeploymentLockObject(postCtx, s.approval, access, commandContext{account: scope.Account, project: scope.Project, projectNumber: access.projectNumber}, s.original.Identity.Name, fresh)
		postErr = err
		document, _ := json.Marshal(struct {
			Schema        string
			Reused        bool
			Before, After json.RawMessage
		}{"DeploymentLockObjectV1", true, object.before, object.after})
		post = deploymentLockObservation{scope: scope, original: s.original, handle: object.handle, exists: object.exists, observedAt: checked, validUntil: until, document: document}
	} else {
		post, postErr = s.read.observeDeploymentLock(postCtx, s.approval, access)
	}
	canceled := postCtx.Err() != nil
	cancel()
	finished := s.read.clock().UTC()
	switch {
	case postErr != nil:
		return submittedFailure("post-write observation")
	case canceled || ctx.Err() != nil || finished.Before(checked) || !finished.Before(until) || !post.freshFor(s.approval, s.original, finished):
		return submittedFailure("post-write observation expired")
	case !post.exists || post.handle.Descriptor != verified.Descriptor || !bytes.Equal(post.handle.Bytes, verified.Bytes):
		return submittedFailure("post-write mismatch")
	case s.owned != nil && (!finished.Before(*s.owned.Record.LeaseUntil) || !finished.Before(*s.owned.Record.AuthorizationValidUntil)):
		return submittedFailure("lease ended")
	}
	if journal.write("verification", struct {
		Schema      string
		Observation json.RawMessage
		Descriptor  control.ProviderObjectDescriptorV1
		ValidUntil  time.Time
	}{"DeploymentLockStoreVerificationV1", post.document, verified.Descriptor, until}) != nil {
		return submittedFailure("verification record")
	}
	final := s.read.clock().UTC()
	if ctx.Err() != nil || final.Before(finished) || !final.Before(until) || !journal.unchanged() {
		return submittedFailure("final check")
	}
	s.last = final
	s.released = next.State == control.LockStateReleased
	v := cloneDeploymentLockHandle(verified)
	s.owned = &v
	// A full refresh may finish after renewal preparation but before this
	// CAS. Its exact readback checked the same owned generation, and its
	// bucket/guard/permission evidence remains valid for the renewed record.
	// Keep that newer custody instead of replacing it with the preparation's
	// older evidence. The write and its immediate reuse keep their own deadline.
	if !s.custodyUntil.After(until) {
		s.ownedAccess = access
		s.custodyUntil, s.custodyReceipt = until, bytes.Clone(admission)
	}
	s.ownedUntil = until
	s.verifiedAt = final
	if bound := final.Add(deploymentLockReadbackReuse); bound.Before(until) {
		s.ownedUntil = bound
	}
	return cloneDeploymentLockHandle(verified), nil
}

// lockStoreRefusalNotes is implemented by a gate that reports which check
// refused a release; the store tells it which of its own write steps failed.
type lockStoreRefusalNotes interface{ noteLockStoreRefusal(stage string) }

// noteWriteRefusal keeps the fixed name of a failed write step and passes it
// to the gate. The caller holds s.mu.
func (s *deploymentLockStore) noteWriteRefusal(stage string) {
	if s.writeRefusal == "" {
		s.writeRefusal = stage
	}
	if notes, ok := s.gate.(lockStoreRefusalNotes); ok {
		notes.noteLockStoreRefusal(stage)
	}
}

// namedAcquisitionFailure adds the refusing write step's fixed name to a
// failed acquisition, so a refused conditional write says which check refused
// (live attempt 98 and GitHub macOS run 48009804426 could not).
func (s *deploymentLockStore) namedAcquisitionFailure(err error) error {
	if s == nil || err == nil {
		return err
	}
	s.mu.Lock()
	refusal := s.writeRefusal
	s.mu.Unlock()
	if refusal == "" {
		return err
	}
	return fmt.Errorf("%w (refused at lock write > %s)", err, refusal)
}

func deploymentLockMatchesApproval(r control.LockRecordV2, a control.DeploymentApproval, at time.Time) bool {
	return deploymentLiveLockMatchesApproval(r, a, at) && (r.State == control.LockStateReleased || at.Sub(*r.HeartbeatAt) < control.OwnershipEvidenceValidity)
}

// The current owned predecessor may be older than the new-write freshness
// window. Renewal requires its original live lease, exact acquisition and fresh
// provider readback; it must not fail merely because the heartbeat interval is
// itself 30 seconds. Proposed writes still use deploymentLockMatchesApproval.
func deploymentLiveLockMatchesApproval(r control.LockRecordV2, a control.DeploymentApproval, at time.Time) bool {
	if !a.ValidAt(at) || r.Project != a.Scope().Project || r.Environment != a.Scope().Environment {
		return false
	}
	if r.State == control.LockStateReleased {
		return true
	}
	var approval struct {
		WorkflowID      string `json:"workflowId"`
		PlanID          string `json:"planId"`
		PlanBytesSHA256 string `json:"planBytesSha256"`
		StepsSHA256     string `json:"stepsSha256"`
	}
	if json.Unmarshal(a.JSON(), &approval) != nil {
		return false
	}
	return r.WorkflowID == approval.WorkflowID && r.OperationID == a.Scope().OperationID && r.PlanID == approval.PlanID && r.PlanV1Hash == approval.PlanBytesSHA256 && r.PlanDocumentSHA256 == a.Scope().PlanSHA256 && r.ContractHash == approval.StepsSHA256 && r.EnvelopeSHA256 == a.Scope().EnvelopeSHA256 && r.EnvelopeBindingSHA256 == a.Scope().EnvelopeSHA256 && r.Holder != nil && r.Holder.Account == a.Scope().Account && r.Holder.Impersonated == "" && r.AuthorizationValidUntil != nil && r.AuthorizationValidUntil.Equal(a.ValidUntil()) && r.HeartbeatAt != nil && !at.Before(*r.HeartbeatAt) && r.LeaseUntil != nil && at.Before(*r.LeaseUntil)
}

func (s *deploymentLockStore) transition(current deploymentLockObservation, generation uint64, next control.LockRecordV2, at time.Time) bool {
	if !current.freshFor(s.approval, s.original, at) || (current.exists && generation != current.handle.Descriptor.Generation) || (!current.exists && generation != 0) {
		return false
	}
	if s.owned == nil && s.closing != nil {
		// A reviewed close releases exactly the failed apply's held record,
		// unchanged since the review, only after its lease plus the margin.
		if !current.exists || current.handle.Descriptor != s.closing.Descriptor || !bytes.Equal(current.handle.Bytes, s.closing.Bytes) || current.handle.Record.State != control.LockStateHeld || current.handle.Record.LeaseUntil == nil || s.closableAt.Before(current.handle.Record.LeaseUntil.Add(provision.FailedApplyCloseMargin)) || at.Before(s.closableAt) {
			return false
		}
		expected, err := control.ReleasedLockRecordV2(current.handle.Record, next.CLIVersion)
		if err != nil {
			return false
		}
		left, _ := json.Marshal(expected)
		right, _ := json.Marshal(next)
		return bytes.Equal(left, right)
	}
	if s.owned == nil {
		return next.State == control.LockStateHeld && (!current.exists || current.handle.Record.State == control.LockStateReleased) && next.Client != nil && next.Client.HeartbeatSequence == 1 && next.AcquiredAt != nil && next.HeartbeatAt != nil && next.AcquiredAt.Equal(*next.HeartbeatAt)
	}
	old := s.owned.Record
	if !current.exists || current.handle.Descriptor != s.owned.Descriptor || !bytes.Equal(current.handle.Bytes, s.owned.Bytes) || !at.Before(*old.LeaseUntil) || !at.Before(*old.AuthorizationValidUntil) {
		return false
	}
	if next.State == control.LockStateHeld {
		return control.ValidateRenewedLockV2(old, next) == nil
	}
	expected, err := control.ReleasedLockRecordV2(old, next.CLIVersion)
	if err != nil {
		return false
	}
	left, _ := json.Marshal(expected)
	right, _ := json.Marshal(next)
	return bytes.Equal(left, right)
}

var _ control.EnvironmentLockStore = (*deploymentLockStore)(nil)

// WriteReturnsExactReadback reports that write returns only the record it read
// back exactly after the upload (generation-pinned media between two current
// metadata reads, then the current lock object again), all under s.mu. The
// ownership actor uses that result instead of a duplicate ReadExact.
func (s *deploymentLockStore) WriteReturnsExactReadback() {}

// observeOwned re-reads the held lock for a caller already holding s.mu. Within
// the newest verified write's custody evidence it reads only the lock object;
// otherwise it repeats the full gate and observation.
func (s *deploymentLockStore) observeOwned(ctx context.Context) (document []byte, access deploymentControlAccess, receipt []byte, until time.Time, handle control.BootstrapLockHandleV2, exists bool, err error) {
	at := s.read.clock().UTC()
	if s.reusesCustody(ctx, at) {
		scope := s.approval.Scope()
		fresh := func() bool {
			now := s.read.clock().UTC()
			return ctx.Err() == nil && !now.Before(at) && now.Before(s.custodyUntil) && s.ownedAccess.freshFor(s.approval, s.original, now)
		}
		object, err := s.read.readDeploymentLockObject(ctx, s.approval, s.ownedAccess, commandContext{account: scope.Account, project: scope.Project, projectNumber: s.ownedAccess.projectNumber}, s.original.Identity.Name, fresh)
		if err != nil {
			s.failed = true
			return nil, deploymentControlAccess{}, nil, time.Time{}, control.BootstrapLockHandleV2{}, false, errDeploymentLockInsert
		}
		document, _ := json.Marshal(struct {
			Schema        string
			Before, After json.RawMessage
		}{"DeploymentLockObjectV1", object.before, object.after})
		s.last = s.read.clock().UTC()
		return document, s.ownedAccess, bytes.Clone(s.custodyReceipt), s.custodyUntil, object.handle, object.exists, nil
	}
	observation, access, receipt, until, err := s.observe(ctx, nil)
	if err != nil {
		return nil, deploymentControlAccess{}, nil, time.Time{}, control.BootstrapLockHandleV2{}, false, err
	}
	return observation.document, access, receipt, until, observation.handle, observation.exists, nil
}

// observeReusing is observe for an owned lock. Within the newest verified
// write's custody evidence (at most the evidence lifetime) it reads only the
// lock object; otherwise, and for every release, the full gate and
// observation run (owner decision 2026-10-13: cheap lock renewals).
func (s *deploymentLockStore) observeReusing(ctx context.Context, next *control.LockRecordV2) (deploymentLockObservation, deploymentControlAccess, []byte, time.Time, error) {
	at := s.read.clock().UTC()
	release := next != nil && next.State == control.LockStateReleased
	if release || !s.reusesCustody(ctx, at) {
		return s.observe(ctx, next)
	}
	scope := s.approval.Scope()
	fresh := func() bool {
		now := s.read.clock().UTC()
		return ctx.Err() == nil && !now.Before(at) && now.Before(s.custodyUntil) && s.ownedAccess.freshFor(s.approval, s.original, now)
	}
	object, err := s.read.readDeploymentLockObject(ctx, s.approval, s.ownedAccess, commandContext{account: scope.Account, project: scope.Project, projectNumber: s.ownedAccess.projectNumber}, s.original.Identity.Name, fresh)
	finished := s.read.clock().UTC()
	if err != nil || finished.Before(at) || !finished.Before(s.custodyUntil) {
		s.failed = true
		return deploymentLockObservation{}, deploymentControlAccess{}, nil, time.Time{}, errDeploymentLockInsert
	}
	document, _ := json.Marshal(struct {
		Schema        string
		Reused        bool
		Before, After json.RawMessage
	}{"DeploymentLockObjectV1", true, object.before, object.after})
	s.last = finished
	observation := deploymentLockObservation{scope: scope, original: s.original, handle: object.handle, exists: object.exists, observedAt: at, validUntil: s.custodyUntil, document: document}
	return observation, s.ownedAccess, bytes.Clone(s.custodyReceipt), s.custodyUntil, nil
}
