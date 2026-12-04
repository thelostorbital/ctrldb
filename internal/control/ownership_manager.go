// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

const (
	BootstrapHeartbeatInterval = 30 * time.Second
	EnvironmentLockLease       = 300 * time.Second
	// OwnershipEvidenceValidity bounds one verified renewal as ownership
	// evidence, from the heartbeat it wrote. It equals the host's proof bound.
	OwnershipEvidenceValidity = hostoperation.MaxOwnershipProofValidity
	// OwnershipEvidenceReuse is how old the newest verified renewal may be
	// for an observation to reuse it instead of renewing again. A renewal
	// must finish inside the previous one's validity: live renewals take
	// 10–60 s and can wait about 45 s behind a control-object write, so
	// renewing once a proof is 30 s old keeps that margin (a 60 s reuse let
	// a live proof expire during its renewal, 2026-10-13).
	OwnershipEvidenceReuse = 30 * time.Second
)

// ownershipEvidenceLifetime is OwnershipEvidenceValidity; tests shorten it so
// wall-clock expiry checks stay fast.
var ownershipEvidenceLifetime = OwnershipEvidenceValidity

type ownershipMode string

const (
	ownershipPrelock  ownershipMode = "bootstrap-owner"
	ownershipLockV2   ownershipMode = "lock-v2"
	ownershipReleased ownershipMode = "released"
)

type OwnershipTicker interface {
	Chan() <-chan time.Time
	Stop()
}

type realManagerTicker struct{ ticker *time.Ticker }

func (ticker realManagerTicker) Chan() <-chan time.Time { return ticker.ticker.C }
func (ticker realManagerTicker) Stop()                  { ticker.ticker.Stop() }

type OwnershipManagerOptions struct {
	Context    context.Context
	Envelope   BootstrapEnvelopeV2
	Owner      BootstrapOwnerV1
	OwnerRef   RecordRefV1
	OwnerStore BootstrapOwnerStore
	LockStore  EnvironmentLockStore
	Clock      func() time.Time
	Ticker     OwnershipTicker
	CLIVersion string
}

type ownershipOperation uint8

const (
	operationAdopt ownershipOperation = iota + 1
	operationCompleteAdoption
	operationRenew
	operationContinuity
	operationRelease
	operationSnapshot
	operationStop
	operationObserve
)

type ownershipRequest struct {
	ctx       context.Context
	operation ownershipOperation
	handle    BootstrapLockHandleV2
	response  chan ownershipResponse
	queuedAt  time.Time // Local monotonic time; never serialized as authority.
}

type ownershipResponse struct {
	evidence     OwnershipEvidence
	handle       BootstrapLockHandleV2
	heartbeatRef RecordRefV1
	mode         ownershipMode
	err          error
}

type OwnershipManager struct {
	clock    func() time.Time // Immutable; bindings use the same clock as the actor.
	requests chan ownershipRequest
	done     chan struct{}

	// Bound observers of every verified renewal, including automatic
	// heartbeats. Each must return without blocking or calling the actor.
	observersMu sync.Mutex
	observers   []func(OwnershipEvidence)
}

type ownershipRuntime struct {
	envelope           BootstrapEnvelopeV2
	owner              BootstrapOwnerV1
	ownerRef           RecordRefV1
	ownerStore         BootstrapOwnerStore
	lockStore          EnvironmentLockStore
	clock              func() time.Time
	ticker             OwnershipTicker
	cliVersion         string
	mode               ownershipMode
	heartbeatSequence  uint64
	heartbeatRef       RecordRefV1
	heartbeatEmittedAt time.Time
	lock               BootstrapLockHandleV2
	// evidence is the newest verified renewal's ownership evidence.
	evidence           OwnershipEvidence
	evidenceVerifiedAt time.Time // Local completion time of the exact readback.
	// verified receives each newly verified renewal's evidence; nil in tests
	// that build a runtime directly.
	verified func(OwnershipEvidence)
	fatal    error
}

func NewOwnershipManager(options OwnershipManagerOptions) (*OwnershipManager, error) {
	if options.Context == nil || options.OwnerStore == nil || options.LockStore == nil ||
		options.Clock == nil || options.CLIVersion == "" || options.Owner.Epoch != 1 ||
		!validRecordRef(options.OwnerRef) ||
		options.OwnerRef.RecordSHA256 != options.Owner.RecordSHA256 ||
		options.Owner.Project != options.Envelope.Project ||
		options.Owner.Environment != options.Envelope.Environment ||
		options.Owner.OperationID != options.Envelope.OperationID ||
		options.Owner.EnvelopeSHA256 != options.Envelope.EnvelopeSHA256 {
		return nil, invalidBootstrapRecord("ownership manager options")
	}
	if err := validateOwnershipAdmission(&options); err != nil {
		return nil, err
	}
	if options.Ticker == nil {
		options.Ticker = realManagerTicker{ticker: time.NewTicker(BootstrapHeartbeatInterval)}
	}
	manager := &OwnershipManager{
		clock:    options.Clock,
		requests: make(chan ownershipRequest),
		done:     make(chan struct{}),
	}
	runtime := &ownershipRuntime{
		envelope:   options.Envelope,
		owner:      options.Owner,
		ownerRef:   options.OwnerRef,
		ownerStore: options.OwnerStore,
		lockStore:  options.LockStore,
		clock:      options.Clock,
		ticker:     options.Ticker,
		cliVersion: options.CLIVersion,
		mode:       ownershipPrelock,
		verified:   manager.notifyVerified,
	}
	if err := runtime.appendBootstrapHeartbeat(options.Context, options.Clock().UTC()); err != nil {
		options.Ticker.Stop()
		return nil, err
	}
	go manager.run(options.Context, runtime)
	return manager, nil
}

// observeVerified registers a non-blocking observer of every renewal the actor
// verifies by exact readback, so a binding's continuity follows automatic
// heartbeats instead of only the renewals its own callers request.
func (manager *OwnershipManager) observeVerified(observer func(OwnershipEvidence)) {
	manager.observersMu.Lock()
	defer manager.observersMu.Unlock()
	manager.observers = append(manager.observers, observer)
}

func (manager *OwnershipManager) notifyVerified(evidence OwnershipEvidence) {
	manager.observersMu.Lock()
	observers := slices.Clone(manager.observers)
	manager.observersMu.Unlock()
	for _, observer := range observers {
		observer(evidence)
	}
}

func (manager *OwnershipManager) run(ctx context.Context, runtime *ownershipRuntime) {
	defer close(manager.done)
	// The lock store's own background work ends with the actor, before done
	// closes, so Stop and Release return only after it has ended.
	defer func() {
		if store, ok := runtime.lockStore.(ownershipBackgroundStopper); ok {
			store.StopBackground()
		}
	}()
	defer runtime.ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			runtime.fatal = fmt.Errorf("%w: ownership context: %v", ErrInvalidStoreRequest, ctx.Err())
			return
		case _, ok := <-runtime.ticker.Chan():
			if !ok {
				runtime.fatal = fmt.Errorf("%w: ownership ticker closed", ErrInvalidStoreRequest)
				return
			}
			// A timer queued during a slow renewal must not start another
			// renewal ahead of an observer already waiting for its result.
			// Serve at most one request here, then still service the tick so
			// snapshot traffic cannot starve automatic maintenance.
			select {
			case request := <-manager.requests:
				if manager.answer(ctx, runtime, request) {
					return
				}
			default:
			}
			if runtime.fatal == nil {
				runtime.fatal = runtime.onTick(ctx, runtime.clock().UTC())
			}
		case request := <-manager.requests:
			if manager.answer(ctx, runtime, request) {
				return
			}
		}
	}
}

// answer serves one serialized request and reports whether the actor must stop.
func (manager *OwnershipManager) answer(ctx context.Context, runtime *ownershipRuntime, request ownershipRequest) bool {
	operationCtx, cancel := context.WithCancel(ctx)
	stopCancel := context.AfterFunc(request.ctx, cancel)
	if request.ctx.Err() != nil {
		cancel()
	}
	response := runtime.handle(operationCtx, request)
	stopCancel()
	cancel()
	response.handle = detachOwnershipHandle(response.handle)
	request.response <- response
	close(request.response)
	if (request.operation == operationStop || request.operation == operationRelease) && response.err == nil {
		return true
	}
	return false
}

func (runtime *ownershipRuntime) onTick(ctx context.Context, at time.Time) error {
	if runtime.mode == ownershipReleased {
		return nil
	}
	if runtime.mode == ownershipPrelock {
		if err := runtime.appendBootstrapHeartbeat(ctx, at); err != nil {
			return err
		}
	}
	if runtime.lock.Record.State == LockStateHeld {
		// Explicit observations renew through this same actor. A queued timer
		// must not immediately repeat that work and delay the next observation.
		// This is scheduling only: it issues no ownership evidence and never
		// skips an expired lease/authorization or a backwards clock.
		r := runtime.lock.Record
		// A held lock renews once its newest verified renewal is no longer
		// reusable, checked on 30-second ticks, so each renewal starts while
		// the previous proof has at least a minute left.
		if runtime.mode == ownershipLockV2 && r.HeartbeatAt != nil && r.LeaseUntil != nil && r.AuthorizationValidUntil != nil && !at.Before(*r.HeartbeatAt) && at.Before(r.HeartbeatAt.Add(OwnershipEvidenceReuse)) && at.Before(*r.LeaseUntil) && at.Before(*r.AuthorizationValidUntil) {
			return ctx.Err()
		}
		if runtime.mode == ownershipLockV2 {
			// A heartbeat also reads the renewed record back, so observations
			// can reuse its evidence instead of renewing again.
			_, err := runtime.observeOwnership(ctx, time.Time{})
			return err
		}
		_, err := runtime.renew(ctx, at)
		return err
	}
	return nil
}

func (runtime *ownershipRuntime) handle(ctx context.Context, request ownershipRequest) (response ownershipResponse) {
	if err := ctx.Err(); err != nil {
		return ownershipResponse{mode: runtime.mode, err: err}
	}
	defer func() {
		// AfterFunc cancellation propagation runs asynchronously. The originating
		// request may already be canceled while the bridged context still looks
		// live. Never publish ownership evidence or success across that boundary.
		if response.err == nil && request.ctx.Err() != nil {
			response = ownershipResponse{mode: runtime.mode, err: request.ctx.Err()}
		}
		// A failed ownership operation may have reached the provider. Never
		// silently retry, renew or release after an ambiguous/lost lease.
		if response.err != nil && (request.operation == operationAdopt || request.operation == operationRenew || request.operation == operationContinuity || request.operation == operationRelease || request.operation == operationObserve) {
			runtime.fatal = response.err
		}
	}()
	if runtime.fatal != nil && request.operation != operationSnapshot && request.operation != operationStop {
		return ownershipResponse{mode: runtime.mode, err: runtime.fatal}
	}
	switch request.operation {
	case operationAdopt:
		handle, err := runtime.adopt(ctx, request.handle)
		return ownershipResponse{handle: handle, heartbeatRef: runtime.heartbeatRef, mode: runtime.mode, err: err}
	case operationCompleteAdoption:
		if runtime.mode != ownershipPrelock || runtime.lock.Record.State != LockStateHeld {
			return ownershipResponse{mode: runtime.mode, err: invalidBootstrapRecord("complete adoption state")}
		}
		runtime.mode = ownershipLockV2
		return ownershipResponse{handle: runtime.lock, heartbeatRef: runtime.heartbeatRef, mode: runtime.mode}
	case operationRenew:
		handle, err := runtime.renew(ctx, runtime.clock().UTC())
		return ownershipResponse{handle: handle, heartbeatRef: runtime.heartbeatRef, mode: runtime.mode, err: err}
	case operationContinuity:
		handle, err := runtime.continuity(ctx)
		return ownershipResponse{handle: handle, heartbeatRef: runtime.heartbeatRef, mode: runtime.mode, err: err}
	case operationRelease:
		handle, err := runtime.release(ctx)
		return ownershipResponse{handle: handle, heartbeatRef: runtime.heartbeatRef, mode: runtime.mode, err: err}
	case operationObserve:
		evidence, err := runtime.observeOwnership(ctx, request.queuedAt)
		return ownershipResponse{evidence: evidence, mode: runtime.mode, err: err}
	case operationSnapshot:
		return ownershipResponse{handle: runtime.lock, heartbeatRef: runtime.heartbeatRef, mode: runtime.mode, err: runtime.fatal}
	case operationStop:
		return ownershipResponse{handle: runtime.lock, heartbeatRef: runtime.heartbeatRef, mode: runtime.mode}
	default:
		return ownershipResponse{mode: runtime.mode, err: ErrInvalidStoreRequest}
	}
}

func (runtime *ownershipRuntime) appendBootstrapHeartbeat(ctx context.Context, emittedAt time.Time) error {
	if runtime.mode != ownershipPrelock {
		return invalidBootstrapRecord("pre-lock authority retired")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if emittedAt.Before(runtime.envelope.Approval.ApprovedAt) || !emittedAt.Before(runtime.envelope.Approval.ValidUntil) {
		return ErrEnvelopeExpired
	}
	sequence := runtime.heartbeatSequence + 1
	if !validUTC(emittedAt) || sequence > 1 && !emittedAt.After(runtime.heartbeatEmittedAt) {
		return invalidBootstrapRecord("bootstrap heartbeat clock regression")
	}
	heartbeat := BootstrapHeartbeatV1{
		Schema:                BootstrapHeartbeatSchemaV1,
		Project:               runtime.envelope.Project,
		Environment:           runtime.envelope.Environment,
		WorkflowID:            runtime.envelope.WorkflowID,
		OperationID:           runtime.envelope.OperationID,
		PlanID:                runtime.envelope.PlanID,
		EnvelopeSHA256:        runtime.envelope.EnvelopeSHA256,
		EnvelopeBindingSHA256: runtime.envelope.EnvelopeBindingSHA256,
		OwnerRef:              runtime.ownerRef,
		Epoch:                 runtime.owner.Epoch,
		HolderSessionID:       runtime.owner.Holder.SessionID,
		Sequence:              sequence,
		EmittedAt:             emittedAt,
	}
	if sequence > 1 {
		previous := runtime.heartbeatRef
		heartbeat.PreviousHeartbeatRef = &previous
	}
	ref, err := runtime.ownerStore.AppendHeartbeat(ctx, heartbeat)
	if err != nil {
		return err
	}
	if sequence > 1 && !ref.Descriptor.TimeCreated.After(runtime.heartbeatRef.Descriptor.TimeCreated) {
		return invalidBootstrapRecord("heartbeat provider time regression")
	}
	runtime.heartbeatSequence = sequence
	runtime.heartbeatRef = ref
	runtime.heartbeatEmittedAt = emittedAt
	return nil
}

func (runtime *ownershipRuntime) adopt(
	ctx context.Context,
	handle BootstrapLockHandleV2,
) (BootstrapLockHandleV2, error) {
	if err := ctx.Err(); err != nil {
		return BootstrapLockHandleV2{}, err
	}
	started := runtime.clock().UTC()
	if runtime.mode != ownershipPrelock || runtime.lock.Record.State == LockStateHeld || runtime.validateAdoptionHandle(handle, started) != nil {
		return BootstrapLockHandleV2{}, invalidBootstrapRecord("lock adoption")
	}
	observed, err := runtime.lockStore.ReadExact(ctx)
	if err != nil {
		return BootstrapLockHandleV2{}, err
	}
	if observed.Descriptor != handle.Descriptor ||
		observed.SHA256 != handle.SHA256 ||
		!bytes.Equal(observed.Bytes, handle.Bytes) {
		return BootstrapLockHandleV2{}, invalidBootstrapRecord("lock adoption readback")
	}
	at := runtime.clock().UTC()
	if ctx.Err() != nil || at.Before(started) || runtime.validateAdoptionHandle(observed, at) != nil {
		return BootstrapLockHandleV2{}, invalidBootstrapRecord("lock adoption current readback")
	}
	runtime.lock = detachOwnershipHandle(observed)
	if runtime.lock.Record.HeartbeatAt != nil && !at.After(*runtime.lock.Record.HeartbeatAt) {
		at = runtime.lock.Record.HeartbeatAt.Add(time.Nanosecond)
	}
	return runtime.renew(ctx, at)
}

// ownershipBackgroundStopper marks a lock store that runs provider work of
// its own beside the actor (a background custody refresh). StopBackground
// cancels that work and returns once it has ended; it must not wait on the
// actor.
type ownershipBackgroundStopper interface{ StopBackground() }

// Renewal preparation is distinct from initial acquisition. It may perform
// slow admission only while the exact existing lease and authorization live.
type ownershipRenewalPreparer interface {
	PrepareRenewal(context.Context, uint64, LockRecordV2) error
}

func (runtime *ownershipRuntime) renew(ctx context.Context, at time.Time) (BootstrapLockHandleV2, error) {
	if runtime.lock.Record.State != LockStateHeld || runtime.mode == ownershipReleased {
		return BootstrapLockHandleV2{}, invalidBootstrapRecord("lock renewal state")
	}
	if runtime.lock.Record.LeaseUntil == nil || !at.Before(*runtime.lock.Record.LeaseUntil) {
		return BootstrapLockHandleV2{}, invalidBootstrapRecord("ownership lease interrupted")
	}
	if runtime.lock.Record.AuthorizationValidUntil == nil ||
		!at.Before(*runtime.lock.Record.AuthorizationValidUntil) {
		return BootstrapLockHandleV2{}, ErrEnvelopeExpired
	}
	next, err := RenewLockRecordV2(runtime.lock.Record, at, runtime.cliVersion)
	if err != nil {
		return BootstrapLockHandleV2{}, err
	}
	if preparer, ok := runtime.lockStore.(ownershipRenewalPreparer); ok {
		if err := preparer.PrepareRenewal(ctx, runtime.lock.Descriptor.Generation, next); err != nil {
			return BootstrapLockHandleV2{}, err
		}
		preparedAt := runtime.clock().UTC()
		if ctx.Err() != nil || preparedAt.Before(at) || !preparedAt.Before(*runtime.lock.Record.LeaseUntil) || !preparedAt.Before(*runtime.lock.Record.AuthorizationValidUntil) {
			return BootstrapLockHandleV2{}, invalidBootstrapRecord("renewal preparation crossed continuity window")
		}
		next, err = RenewLockRecordV2(runtime.lock.Record, preparedAt, runtime.cliVersion)
		if err != nil {
			return BootstrapLockHandleV2{}, err
		}
		at = preparedAt
	}
	updated, err := runtime.lockStore.CompareAndSwap(ctx, runtime.lock.Descriptor.Generation, next)
	if err != nil {
		return BootstrapLockHandleV2{}, err
	}
	completed := runtime.clock().UTC()
	if ctx.Err() != nil || completed.Before(at) || !completed.Before(*runtime.lock.Record.LeaseUntil) || !completed.Before(*runtime.lock.Record.AuthorizationValidUntil) {
		return BootstrapLockHandleV2{}, invalidBootstrapRecord("ownership renewal outcome crossed continuity window")
	}
	if err := ValidateRenewedLockV2(runtime.lock.Record, updated.Record); err != nil {
		return BootstrapLockHandleV2{}, err
	}
	runtime.lock = updated
	return updated, nil
}

func (runtime *ownershipRuntime) continuity(ctx context.Context) (BootstrapLockHandleV2, error) {
	if runtime.mode != ownershipLockV2 {
		return BootstrapLockHandleV2{}, invalidBootstrapRecord("continuity authority")
	}
	before := runtime.lock
	after, err := runtime.renew(ctx, runtime.clock().UTC())
	if err != nil {
		return BootstrapLockHandleV2{}, err
	}
	at := runtime.clock().UTC()
	if after.Record.HeartbeatAt != nil && !at.After(*after.Record.HeartbeatAt) {
		at = after.Record.HeartbeatAt.Add(time.Nanosecond)
	}
	stale, err := RenewLockRecordV2(after.Record, at, runtime.cliVersion)
	if err != nil {
		return BootstrapLockHandleV2{}, err
	}
	if _, err := runtime.lockStore.CompareAndSwap(ctx, before.Descriptor.Generation, stale); !errors.Is(err, ErrPreconditionFailed) {
		return BootstrapLockHandleV2{}, fmt.Errorf("%w: stale continuity CAS = %v", ErrInvalidBootstrapRecord, err)
	}
	observed, err := runtime.lockStore.ReadExact(ctx)
	if err != nil {
		return BootstrapLockHandleV2{}, err
	}
	if observed.Descriptor != after.Descriptor ||
		observed.Record.AcquisitionID != before.Record.AcquisitionID ||
		observed.Record.State != LockStateHeld {
		return BootstrapLockHandleV2{}, invalidBootstrapRecord("continuity final readback")
	}
	runtime.lock = observed
	return observed, nil
}

func (runtime *ownershipRuntime) release(ctx context.Context) (BootstrapLockHandleV2, error) {
	if runtime.mode != ownershipLockV2 || runtime.lock.Record.State != LockStateHeld {
		return BootstrapLockHandleV2{}, invalidBootstrapRecord("release authority")
	}
	released, err := ReleasedLockRecordV2(runtime.lock.Record, runtime.cliVersion)
	if err != nil {
		return BootstrapLockHandleV2{}, err
	}
	handle, err := runtime.lockStore.CompareAndSwap(ctx, runtime.lock.Descriptor.Generation, released)
	if err != nil {
		return BootstrapLockHandleV2{}, err
	}
	if handle.Record.State != LockStateReleased {
		return BootstrapLockHandleV2{}, invalidBootstrapRecord("release readback")
	}
	runtime.lock = handle
	runtime.mode = ownershipReleased
	return handle, nil
}

func (manager *OwnershipManager) request(
	ctx context.Context,
	operation ownershipOperation,
	handle BootstrapLockHandleV2,
) (ownershipResponse, error) {
	if manager == nil || ctx == nil {
		return ownershipResponse{}, ErrInvalidStoreRequest
	}
	if err := ctx.Err(); err != nil {
		return ownershipResponse{}, err
	}
	response := make(chan ownershipResponse, 1)
	request := ownershipRequest{ctx: ctx, operation: operation, handle: detachOwnershipHandle(handle), response: response, queuedAt: time.Now()}
	select {
	case manager.requests <- request:
	case <-manager.done:
		return ownershipResponse{}, fmt.Errorf("%w: ownership manager stopped", ErrInvalidStoreRequest)
	case <-ctx.Done():
		return ownershipResponse{}, ctx.Err()
	}
	select {
	case result := <-response:
		return result, result.err
	case <-manager.done:
		// The actor publishes a response before closing done. Preserve that
		// verified outcome when both channels become ready together.
		select {
		case result := <-response:
			return result, result.err
		default:
			return ownershipResponse{}, fmt.Errorf("%w: ownership manager stopped", ErrInvalidStoreRequest)
		}
	case <-ctx.Done():
		return ownershipResponse{}, ctx.Err()
	}
}

func (manager *OwnershipManager) Adopt(ctx context.Context, handle BootstrapLockHandleV2) (BootstrapLockHandleV2, error) {
	result, err := manager.request(ctx, operationAdopt, handle)
	return result.handle, err
}

func (manager *OwnershipManager) CompleteAdoption(ctx context.Context) error {
	_, err := manager.request(ctx, operationCompleteAdoption, BootstrapLockHandleV2{})
	return err
}

func (manager *OwnershipManager) RenewNow(ctx context.Context) (BootstrapLockHandleV2, error) {
	result, err := manager.request(ctx, operationRenew, BootstrapLockHandleV2{})
	return result.handle, err
}

func (manager *OwnershipManager) ProveContinuity(ctx context.Context) (BootstrapLockHandleV2, error) {
	result, err := manager.request(ctx, operationContinuity, BootstrapLockHandleV2{})
	return result.handle, err
}

func (manager *OwnershipManager) Release(ctx context.Context) (BootstrapLockHandleV2, error) {
	result, err := manager.request(ctx, operationRelease, BootstrapLockHandleV2{})
	return result.handle, err
}

func (manager *OwnershipManager) Snapshot(ctx context.Context) (BootstrapLockHandleV2, RecordRefV1, string, error) {
	result, err := manager.request(ctx, operationSnapshot, BootstrapLockHandleV2{})
	return result.handle, result.heartbeatRef, string(result.mode), err
}

// Stop waits for local ownership maintenance to end. It never releases the
// remote lock. Concurrent or repeated calls converge on done; a canceled call
// does not consume the ability to stop later.
func (manager *OwnershipManager) Stop(ctx context.Context) error {
	if manager == nil || ctx == nil || manager.done == nil || manager.requests == nil {
		return ErrInvalidStoreRequest
	}
	select {
	case <-manager.done:
		return nil
	default:
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := manager.request(ctx, operationStop, BootstrapLockHandleV2{})
	if err != nil {
		select {
		case <-manager.done:
			return nil
		default:
			return err
		}
	}
	select {
	case <-manager.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
