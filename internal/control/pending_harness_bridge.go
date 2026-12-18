// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"fmt"
	"sync"

	"github.com/thelostorbital/ctrldb/internal/isolation"
)

type PendingHarnessBridge interface {
	CreateAndVerifyPending(context.Context, VerifiedPhaseClaim, isolation.HarnessStateV1) (RecordRefV1, error)
	CreateAndVerifyAdoption(context.Context, BootstrapLockAdoptedV1) (RecordRefV1, error)
	Retire() error
}

type BoundPendingHarnessBridge struct {
	mutex         sync.Mutex
	retired       bool
	control       ControlStore
	audit         AuditStore
	envelope      BootstrapEnvelopeV2
	adoptionClaim *VerifiedPhaseClaim
	pendingRef    RecordRefV1
	pendingState  isolation.HarnessStateV1
}

func NewPendingHarnessBridge(
	control ControlStore,
	audit AuditStore,
	envelope BootstrapEnvelopeV2,
) (*BoundPendingHarnessBridge, error) {
	if control == nil || audit == nil {
		return nil, ErrInvalidStoreRequest
	}
	verified, _, err := VerifyBootstrapEnvelopeV2(envelope)
	if err != nil {
		return nil, invalidBootstrapRecord("pending bridge envelope")
	}
	envelope = verified
	return &BoundPendingHarnessBridge{control: control, audit: audit, envelope: envelope}, nil
}

func (bridge *BoundPendingHarnessBridge) CreateAndVerifyPending(
	ctx context.Context,
	claim VerifiedPhaseClaim,
	state isolation.HarnessStateV1,
) (RecordRefV1, error) {
	bridge.mutex.Lock()
	defer bridge.mutex.Unlock()
	if err := bridge.authorize(claim); err != nil {
		return RecordRefV1{}, err
	}
	if claim.Record.Phase != "bootstrap-lock-adopt" ||
		claim.Record.Authority.Kind != AuthorityLockV2 {
		return RecordRefV1{}, invalidBootstrapRecord("pending bridge claim kind")
	}
	encoded, err := state.CanonicalJSON()
	if err != nil || len(encoded) == 0 || len(encoded) > MaxPendingHarnessBytes {
		return RecordRefV1{}, invalidBootstrapRecord("pending harness bytes")
	}
	name := HarnessStateObjectName()
	descriptor, err := bridge.control.Create(ctx, name, encoded)
	if err != nil {
		return RecordRefV1{}, err
	}
	object, err := bridge.control.Read(ctx, name)
	if err != nil || object.Descriptor != descriptor ||
		!descriptor.MatchesContent(encoded) || !bytes.Equal(object.Content, encoded) {
		return RecordRefV1{}, invalidBootstrapRecord("pending harness readback")
	}
	parsed, err := isolation.ParseHarnessStateV1(object.Content)
	if err != nil || parsed.IntegritySHA256() != state.IntegritySHA256() {
		return RecordRefV1{}, invalidBootstrapRecord("pending harness integrity")
	}
	ref := RecordRefV1{
		Name:         name.String(),
		Descriptor:   ProviderDescriptor(descriptor),
		RecordSHA256: parsed.IntegritySHA256(),
	}
	claimCopy := claim
	bridge.adoptionClaim = &claimCopy
	bridge.pendingRef = ref
	bridge.pendingState = parsed
	return ref, nil
}

func (bridge *BoundPendingHarnessBridge) CreateAndVerifyAdoption(
	ctx context.Context,
	adoption BootstrapLockAdoptedV1,
) (RecordRefV1, error) {
	bridge.mutex.Lock()
	defer bridge.mutex.Unlock()
	if bridge == nil || bridge.retired {
		return RecordRefV1{}, fmt.Errorf("%w: pending bridge retired", ErrInvalidStoreRequest)
	}
	if adoption.Project != bridge.envelope.Project ||
		adoption.Environment != bridge.envelope.Environment ||
		adoption.OperationID != bridge.envelope.OperationID ||
		adoption.EnvelopeSHA256 != bridge.envelope.EnvelopeSHA256 {
		return RecordRefV1{}, invalidBootstrapRecord("adoption bridge binding")
	}
	if err := bridge.validateAdoptionEvidence(ctx, adoption); err != nil {
		return RecordRefV1{}, err
	}
	adoption, encoded, err := SealBootstrapLockAdoptedV1(adoption)
	if err != nil {
		return RecordRefV1{}, err
	}
	name, err := BootstrapLockAdoptedObjectName(adoption.Environment, adoption.OperationID)
	if err != nil {
		return RecordRefV1{}, err
	}
	descriptor, err := bridge.audit.Create(ctx, name, encoded)
	if err != nil {
		return RecordRefV1{}, err
	}
	object, err := bridge.audit.Read(ctx, name)
	if err != nil || object.Descriptor != descriptor ||
		!descriptor.MatchesContent(encoded) || !bytes.Equal(object.Content, encoded) {
		return RecordRefV1{}, invalidBootstrapRecord("adoption readback")
	}
	parsed, err := ParseBootstrapLockAdoptedV1(object.Content)
	if err != nil || parsed.RecordSHA256 != adoption.RecordSHA256 {
		return RecordRefV1{}, invalidBootstrapRecord("adoption parse readback")
	}
	return RecordRefV1{
		Name:         name.String(),
		Descriptor:   ProviderDescriptor(descriptor),
		RecordSHA256: parsed.RecordSHA256,
	}, nil
}

func (bridge *BoundPendingHarnessBridge) validateAdoptionEvidence(
	ctx context.Context,
	adoption BootstrapLockAdoptedV1,
) error {
	if bridge.adoptionClaim == nil || !validRecordRef(bridge.pendingRef) ||
		bridge.pendingState.IntegritySHA256() == "" {
		return invalidBootstrapRecord("adoption bridge sequence")
	}
	claim := bridge.adoptionClaim.Record
	authority := claim.Authority
	if claim.Phase != "bootstrap-lock-adopt" || authority.Kind != AuthorityLockV2 ||
		authority.Lock == nil || adoption.OwnerRef != authority.OwnerRef ||
		adoption.OwnerSHA256 != authority.OwnerSHA256 || adoption.OwnerEpoch != authority.OwnerEpoch ||
		adoption.HolderSessionID != authority.HolderSessionID ||
		adoption.FirstLockHeartbeat != *authority.Lock ||
		adoption.FirstLockHeartbeatSHA256 != authority.LockSHA256 ||
		adoption.AcquisitionID != authority.AcquisitionID ||
		adoption.PendingHarnessRef != bridge.pendingRef ||
		adoption.PendingHarnessIntegritySHA256 != bridge.pendingState.IntegritySHA256() ||
		bridge.pendingState.ControlRecordGeneration() != adoption.Lock.Generation ||
		adoption.FirstLockHeartbeat.Generation <= adoption.Lock.Generation {
		return invalidBootstrapRecord("adoption bridge claim binding")
	}
	pending, err := bridge.control.Read(ctx, HarnessStateObjectName())
	if err != nil || ProviderDescriptor(pending.Descriptor) != bridge.pendingRef.Descriptor ||
		!pending.Descriptor.MatchesContent(pending.Content) {
		return invalidBootstrapRecord("adoption pending readback")
	}
	parsedPending, err := isolation.ParseHarnessStateV1(pending.Content)
	if err != nil || parsedPending.IntegritySHA256() != bridge.pendingRef.RecordSHA256 {
		return invalidBootstrapRecord("adoption pending lineage")
	}
	ownerName := AuditObjectName{value: adoption.OwnerRef}
	ownerObject, err := bridge.audit.Read(ctx, ownerName)
	owner, parseErr := ParseBootstrapOwnerV1(ownerObject.Content)
	if err != nil || parseErr != nil || !ownerObject.Descriptor.MatchesContent(ownerObject.Content) ||
		owner.RecordSHA256 != adoption.OwnerSHA256 || owner.Epoch != adoption.OwnerEpoch ||
		owner.Holder.SessionID != adoption.HolderSessionID {
		return invalidBootstrapRecord("adoption owner lineage")
	}
	lockName, err := LockObjectName(adoption.Environment)
	if err != nil || lockName.String() != adoption.LockRef {
		return invalidBootstrapRecord("adoption lock path")
	}
	current, err := bridge.control.Read(ctx, lockName)
	lock, parseErr := ParseLockRecordV2(current.Content)
	if err != nil || parseErr != nil || !current.Descriptor.MatchesContent(current.Content) ||
		lock.State != LockStateHeld || lock.AcquisitionID != adoption.AcquisitionID ||
		lock.Holder == nil || lock.Holder.SessionID != adoption.HolderSessionID ||
		uint64(current.Descriptor.Generation) < adoption.FirstLockHeartbeat.Generation ||
		adoption.AdoptedAt.Before(ownerObject.Descriptor.TimeCreated) {
		return invalidBootstrapRecord("adoption current lock lineage")
	}
	return nil
}

func (bridge *BoundPendingHarnessBridge) Retire() error {
	if bridge == nil {
		return ErrInvalidStoreRequest
	}
	bridge.mutex.Lock()
	defer bridge.mutex.Unlock()
	if bridge.retired {
		return fmt.Errorf("%w: pending bridge already retired", ErrInvalidStoreRequest)
	}
	bridge.retired = true
	return nil
}

func (bridge *BoundPendingHarnessBridge) authorize(claim VerifiedPhaseClaim) error {
	if bridge == nil || bridge.retired {
		return fmt.Errorf("%w: pending bridge retired", ErrInvalidStoreRequest)
	}
	if claim.Record.Project != bridge.envelope.Project ||
		claim.Record.Environment != bridge.envelope.Environment ||
		claim.Record.OperationID != bridge.envelope.OperationID ||
		claim.Record.EnvelopeSHA256 != bridge.envelope.EnvelopeSHA256 ||
		claim.Ref.RecordSHA256 != claim.Record.RecordSHA256 ||
		!claim.Ref.Descriptor.ObjectDescriptor().MatchesContent(claim.Bytes) {
		return invalidBootstrapRecord("pending bridge claim")
	}
	parsed, err := ParseBootstrapPhaseClaimV1(claim.Bytes)
	if err != nil || !equalCanonicalValue(parsed, claim.Record) {
		return invalidBootstrapRecord("pending bridge claim bytes")
	}
	return nil
}

var _ PendingHarnessBridge = (*BoundPendingHarnessBridge)(nil)
