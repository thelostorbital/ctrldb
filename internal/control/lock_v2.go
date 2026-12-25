// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"
)

type BootstrapLockHandleV2 struct {
	Record     LockRecordV2
	Bytes      []byte
	SHA256     string
	Descriptor ProviderObjectDescriptorV1
}

type EnvironmentLockStore interface {
	CreateHeld(context.Context, LockRecordV2) (BootstrapLockHandleV2, error)
	ReadExact(context.Context) (BootstrapLockHandleV2, error)
	CompareAndSwap(context.Context, uint64, LockRecordV2) (BootstrapLockHandleV2, error)
}

type BoundEnvironmentLockStore struct {
	store ControlStore
	name  ControlObjectName
}

func NewEnvironmentLockStore(store ControlStore, environment string) (*BoundEnvironmentLockStore, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: nil environment lock store", ErrInvalidStoreRequest)
	}
	name, err := LockObjectName(environment)
	if err != nil {
		return nil, err
	}
	return &BoundEnvironmentLockStore{store: store, name: name}, nil
}

func (store *BoundEnvironmentLockStore) CreateHeld(ctx context.Context, record LockRecordV2) (BootstrapLockHandleV2, error) {
	if record.State != LockStateHeld || !store.matchesEnvironment(record) {
		return BootstrapLockHandleV2{}, invalidBootstrapRecord("held lock create")
	}
	sealed, encoded, err := SealLockRecordV2(record)
	if err != nil {
		return BootstrapLockHandleV2{}, err
	}
	descriptor, err := store.store.Create(ctx, store.name, encoded)
	if err != nil {
		return BootstrapLockHandleV2{}, err
	}
	return store.verifyReadback(ctx, sealed, encoded, descriptor)
}

func (store *BoundEnvironmentLockStore) ReadExact(ctx context.Context) (BootstrapLockHandleV2, error) {
	if store == nil || store.store == nil {
		return BootstrapLockHandleV2{}, ErrInvalidStoreRequest
	}
	object, err := store.store.Read(ctx, store.name)
	if err != nil {
		return BootstrapLockHandleV2{}, err
	}
	record, err := ParseLockRecordV2(object.Content)
	if err != nil || !store.matchesEnvironment(record) || !object.Descriptor.MatchesContent(object.Content) {
		return BootstrapLockHandleV2{}, invalidBootstrapRecord("lock readback")
	}
	return BootstrapLockHandleV2{
		Record:     record,
		Bytes:      append([]byte(nil), object.Content...),
		SHA256:     record.RecordSHA256,
		Descriptor: ProviderDescriptor(object.Descriptor),
	}, nil
}

func (store *BoundEnvironmentLockStore) CompareAndSwap(
	ctx context.Context,
	expected uint64,
	record LockRecordV2,
) (BootstrapLockHandleV2, error) {
	if expected == 0 || !store.matchesEnvironment(record) {
		return BootstrapLockHandleV2{}, ErrInvalidStoreRequest
	}
	sealed, encoded, err := SealLockRecordV2(record)
	if err != nil {
		return BootstrapLockHandleV2{}, err
	}
	descriptor, err := store.store.CompareAndSwap(ctx, store.name, Generation(expected), encoded)
	if err != nil {
		return BootstrapLockHandleV2{}, err
	}
	return store.verifyReadback(ctx, sealed, encoded, descriptor)
}

// The object's fixed name and the embedded environment must agree. A valid
// record hash proves integrity, not that it belongs in this bound lock slot.
func (store *BoundEnvironmentLockStore) matchesEnvironment(record LockRecordV2) bool {
	if store == nil || store.store == nil {
		return false
	}
	name, err := LockObjectName(record.Environment)
	return err == nil && name == store.name
}

func (store *BoundEnvironmentLockStore) verifyReadback(
	ctx context.Context,
	record LockRecordV2,
	encoded []byte,
	descriptor ObjectDescriptor,
) (BootstrapLockHandleV2, error) {
	object, err := store.store.Read(ctx, store.name)
	if err != nil {
		return BootstrapLockHandleV2{}, err
	}
	if object.Descriptor != descriptor || !descriptor.MatchesContent(encoded) ||
		!bytes.Equal(object.Content, encoded) {
		return BootstrapLockHandleV2{}, invalidBootstrapRecord("lock descriptor readback")
	}
	parsed, err := ParseLockRecordV2(object.Content)
	if err != nil || !store.matchesEnvironment(parsed) || parsed.RecordSHA256 != record.RecordSHA256 {
		return BootstrapLockHandleV2{}, invalidBootstrapRecord("lock record readback")
	}
	return BootstrapLockHandleV2{
		Record:     parsed,
		Bytes:      append([]byte(nil), encoded...),
		SHA256:     parsed.RecordSHA256,
		Descriptor: ProviderDescriptor(descriptor),
	}, nil
}

func NewHeldLockRecordV2(
	envelope BootstrapEnvelopeV2,
	holder BootstrapHolderV1,
	acquisitionID string,
	at, authorizationValidUntil time.Time,
	cliVersion string,
) (LockRecordV2, error) {
	value := LockRecordV2{
		Schema:                  LockRecordSchemaV2,
		Project:                 envelope.Project,
		Environment:             envelope.Environment,
		State:                   LockStateHeld,
		WorkflowID:              envelope.WorkflowID,
		OperationID:             envelope.OperationID,
		PlanID:                  envelope.PlanID,
		PlanV1Hash:              envelope.PlanV1Hash,
		PlanDocumentSHA256:      envelope.PlanDocumentSHA256,
		ContractHash:            envelope.ContractHash,
		EnvelopeSHA256:          envelope.EnvelopeSHA256,
		EnvelopeBindingSHA256:   envelope.EnvelopeBindingSHA256,
		AcquisitionID:           acquisitionID,
		Holder:                  &holder,
		AcquiredAt:              timePointer(at.UTC()),
		HeartbeatAt:             timePointer(at.UTC()),
		LeaseUntil:              timePointer(at.UTC().Add(300 * time.Second)),
		AuthorizationValidUntil: timePointer(authorizationValidUntil.UTC()),
		ExcludesHostAutomations: true,
		Readers:                 []string{},
		Client:                  &LockClientV1{Schema: LockClientSchemaV1, HeartbeatSequence: 1},
		CLIVersion:              cliVersion,
	}
	sealed, _, err := SealLockRecordV2(value)
	return sealed, err
}

func RenewLockRecordV2(current LockRecordV2, heartbeatAt time.Time, cliVersion string) (LockRecordV2, error) {
	if current.State != LockStateHeld || current.Client == nil || current.HeartbeatAt == nil ||
		!heartbeatAt.After(*current.HeartbeatAt) {
		return LockRecordV2{}, invalidBootstrapRecord("lock renewal")
	}
	next := current
	next.HeartbeatAt = timePointer(heartbeatAt.UTC())
	next.LeaseUntil = timePointer(heartbeatAt.UTC().Add(300 * time.Second))
	next.Client = &LockClientV1{
		Schema:            LockClientSchemaV1,
		HeartbeatSequence: current.Client.HeartbeatSequence + 1,
	}
	next.CLIVersion = cliVersion
	next.RecordSHA256 = ""
	sealed, encoded, err := SealLockRecordV2(next)
	if err != nil {
		return LockRecordV2{}, err
	}
	if err := ValidateRenewedLockV2(current, sealed); err != nil {
		return LockRecordV2{}, err
	}
	// Do not share holder/timestamp pointers with the currently owned record.
	return ParseLockRecordV2(encoded)
}

func ReleasedLockRecordV2(current LockRecordV2, cliVersion string) (LockRecordV2, error) {
	if current.State != LockStateHeld {
		return LockRecordV2{}, invalidBootstrapRecord("release source")
	}
	value := LockRecordV2{
		Schema:      LockRecordSchemaV2,
		Project:     current.Project,
		Environment: current.Environment,
		State:       LockStateReleased,
		Readers:     []string{},
		CLIVersion:  cliVersion,
	}
	sealed, _, err := SealLockRecordV2(value)
	return sealed, err
}

// ProveLockContinuityV2 renews once, proves the prior generation is stale,
// and returns the same acquisition still held.
func ProveLockContinuityV2(
	ctx context.Context,
	store EnvironmentLockStore,
	heartbeatAt time.Time,
	cliVersion string,
) (BootstrapLockHandleV2, error) {
	if store == nil {
		return BootstrapLockHandleV2{}, ErrInvalidStoreRequest
	}
	before, err := store.ReadExact(ctx)
	if err != nil {
		return BootstrapLockHandleV2{}, err
	}
	renewed, err := RenewLockRecordV2(before.Record, heartbeatAt, cliVersion)
	if err != nil {
		return BootstrapLockHandleV2{}, err
	}
	after, err := store.CompareAndSwap(ctx, before.Descriptor.Generation, renewed)
	if err != nil {
		return BootstrapLockHandleV2{}, err
	}
	staleCandidate, err := RenewLockRecordV2(after.Record, heartbeatAt.Add(time.Second), cliVersion)
	if err != nil {
		return BootstrapLockHandleV2{}, err
	}
	if _, err := store.CompareAndSwap(ctx, before.Descriptor.Generation, staleCandidate); !errors.Is(err, ErrPreconditionFailed) {
		return BootstrapLockHandleV2{}, fmt.Errorf("%w: stale lock CAS = %v", ErrInvalidBootstrapRecord, err)
	}
	final, err := store.ReadExact(ctx)
	if err != nil {
		return BootstrapLockHandleV2{}, err
	}
	if final.Record.State != LockStateHeld ||
		final.Record.AcquisitionID != before.Record.AcquisitionID ||
		final.Descriptor.Generation != after.Descriptor.Generation ||
		!bytes.Equal(final.Bytes, after.Bytes) {
		return BootstrapLockHandleV2{}, invalidBootstrapRecord("continuity readback")
	}
	return final, nil
}

var _ EnvironmentLockStore = (*BoundEnvironmentLockStore)(nil)
