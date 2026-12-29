// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

var (
	// ErrStepNotAdmitted is returned when an intent is not a K1-K5 storage
	// step or its resources do not match the envelope.
	ErrStepNotAdmitted = errors.New("storage step not admitted")
	// ErrStepVerificationFailed is returned when post-mutation observation
	// does not equal the desired state.
	ErrStepVerificationFailed = errors.New("storage step verification failed")
)

// StorageStepPort is the retained V1 adapter surface. StorageExecutor uses it
// only to verify the caller's binding before failing closed. PortControlStore
// still uses its object methods as a narrow adapter. There is no delete method.
type StorageStepPort interface {
	AuditBucketPort
	// AuthorizedStep returns the envelope binding hash, operation ID, and
	// step ID the port was authorized for; the executor refuses a port that
	// is not bound to the executing envelope and intent.
	AuthorizedStep() (envelopeBindingSHA256, operationID, stepID string)
	CreateControlBucket(ctx context.Context, identity BucketIdentity) error
	EnableVersioning(ctx context.Context, identity BucketIdentity) error
	GetBindings(ctx context.Context, identity BucketIdentity) ([]BucketBinding, error)
	AddBinding(ctx context.Context, identity BucketIdentity, binding BucketBinding) error
	RemoveBinding(ctx context.Context, identity BucketIdentity, binding BucketBinding) error
	UploadControlCreateOnly(ctx context.Context, identity BucketIdentity, object ControlObjectName, content []byte) (ObjectDescriptor, error)
	UploadIfGenerationMatch(ctx context.Context, identity BucketIdentity, object ControlObjectName, expected Generation, content []byte) (ObjectDescriptor, error)
	DescribeControlObject(ctx context.Context, identity BucketIdentity, object ControlObjectName) (ObjectDescriptor, bool, error)
	ReadControlObject(ctx context.Context, identity BucketIdentity, object ControlObjectName) ([]byte, ObjectDescriptor, bool, error)
}

// StepOutcome is the executor's durable-record input for one attempt.
type StepOutcome struct {
	StepID string
	Kind   bootstrap.IntentKind
}

// StorageExecutor is retained only as a fail-closed boundary for callers of
// the superseded V1 execution API. V2 bootstrap steps are executed exclusively
// by BootstrapCoordinator through verified-claim capabilities.
type StorageExecutor struct {
	directory StateDirectory
	clock     func() time.Time
}

// NewStorageExecutor binds the state directory used by the K1 handoff.
func NewStorageExecutor(directory StateDirectory, clock func() time.Time) (*StorageExecutor, error) {
	if directory.path == "" || clock == nil {
		return nil, fmt.Errorf("%w: executor construction", ErrInvalidStoreRequest)
	}
	return &StorageExecutor{directory: directory, clock: clock}, nil
}

// StepContext carries the sealed step IDs the journal records as DONE so even
// a legacy refusal does not accept an altered dependency history.
type StepContext struct {
	CompletedSteps []string
}

// Execute validates the legacy request far enough to reject altered or
// mis-bound input, then refuses every registered V2 bootstrap intent. This
// prevents a compatibility caller from reaching the old K4 lock seed or K5
// acquire/release implementation.
func (executor *StorageExecutor) Execute(ctx context.Context, envelope BootstrapEnvelopeV1, intent bootstrap.StepIntent, port StorageStepPort, step StepContext) (StepOutcome, error) {
	if executor == nil || port == nil {
		return StepOutcome{}, fmt.Errorf("%w: executor or port", ErrInvalidStoreRequest)
	}
	if err := storeContext(ctx); err != nil {
		return StepOutcome{}, err
	}
	if err := admitStep(envelope, intent, step.CompletedSteps); err != nil {
		return StepOutcome{}, err
	}
	binding, operationID, stepID := port.AuthorizedStep()
	if binding != envelope.EnvelopeBindingSHA256() || operationID != envelope.OperationID() || stepID != intent.StepID {
		return StepOutcome{}, fmt.Errorf("%w: port is not authorized for this envelope and step", ErrStepNotAdmitted)
	}
	if err := envelope.validAt(executor.clock().UTC()); err != nil {
		return StepOutcome{}, err
	}
	switch intent.Kind {
	case bootstrap.IntentAuditBootstrap, bootstrap.IntentControlBucket,
		bootstrap.IntentBootstrapOwner, bootstrap.IntentBootstrapLock,
		bootstrap.IntentLockAdoption, bootstrap.IntentAuditRetention,
		bootstrap.IntentBucketIAM, bootstrap.IntentSeedControl,
		bootstrap.IntentLockContinuity, bootstrap.IntentLockRelease:
		return StepOutcome{}, fmt.Errorf("%w: V2 bootstrap intent %s requires the V2 coordinator", ErrStepNotAdmitted, intent.Kind)
	default:
		return StepOutcome{}, fmt.Errorf("%w: kind %s", ErrStepNotAdmitted, intent.Kind)
	}
}

func admitStep(envelope BootstrapEnvelopeV1, intent bootstrap.StepIntent, completed []string) error {
	if envelope.hash == "" || intent.EnvelopeBindingSHA256 != envelope.EnvelopeBindingSHA256() ||
		intent.ExecutingIdentity != envelope.Plan().Intents()[0].ExecutingIdentity {
		return fmt.Errorf("%w: intent is not bound to this envelope", ErrStepNotAdmitted)
	}
	var registered *bootstrap.StepIntent
	for _, candidate := range envelope.Plan().Intents() {
		if candidate.StepID == intent.StepID {
			copy := candidate
			registered = &copy
		}
	}
	if registered == nil || !equalCanonicalValue(*registered, intent) {
		return fmt.Errorf("%w: intent differs from the sealed plan", ErrStepNotAdmitted)
	}
	done := make(map[string]struct{}, len(completed))
	for _, id := range completed {
		done[id] = struct{}{}
	}
	for _, dependency := range intent.Dependencies {
		if _, ok := done[dependency]; !ok {
			return fmt.Errorf("%w: dependency %s is not durably complete", ErrStepNotAdmitted, dependency)
		}
	}
	switch intent.Kind {
	case bootstrap.IntentAuditBootstrap, bootstrap.IntentAuditRetention, bootstrap.IntentControlBucket,
		bootstrap.IntentBucketIAM, bootstrap.IntentSeedControl, bootstrap.IntentBootstrapOwner,
		bootstrap.IntentBootstrapLock, bootstrap.IntentLockAdoption, bootstrap.IntentLockContinuity,
		bootstrap.IntentLockRelease:
		return nil
	}
	return fmt.Errorf("%w: kind %s", ErrStepNotAdmitted, intent.Kind)
}

// ControlSoftDeleteSeconds is the required 30-day control-bucket policy.
const ControlSoftDeleteSeconds int64 = 30 * 24 * 60 * 60

// ControlStoragePort is the record-only provider surface. A control store
// needs no bucket creation, retention or IAM mutation capability.
type ControlStoragePort interface {
	UploadControlCreateOnly(context.Context, BucketIdentity, ControlObjectName, []byte) (ObjectDescriptor, error)
	UploadIfGenerationMatch(context.Context, BucketIdentity, ControlObjectName, Generation, []byte) (ObjectDescriptor, error)
	ReadControlObject(context.Context, BucketIdentity, ControlObjectName) ([]byte, ObjectDescriptor, bool, error)
}

// PortControlStore adapts a ControlStoragePort bound to the control bucket into
// the ControlStore interface. Create is create-only, CompareAndSwap needs a
// positive generation, and there is no delete.
type PortControlStore struct {
	port     ControlStoragePort
	identity BucketIdentity
}

// NewPortControlStore binds port to the control bucket identity.
func NewPortControlStore(port ControlStoragePort, identity BucketIdentity) *PortControlStore {
	return &PortControlStore{port: port, identity: identity}
}

func (store *PortControlStore) Create(ctx context.Context, name ControlObjectName, content []byte) (ObjectDescriptor, error) {
	if store == nil || store.port == nil || name.value == "" {
		return ObjectDescriptor{}, ErrInvalidStoreRequest
	}
	return store.port.UploadControlCreateOnly(ctx, store.identity, name, content)
}

func (store *PortControlStore) Read(ctx context.Context, name ControlObjectName) (StoredObject, error) {
	if store == nil || store.port == nil || name.value == "" {
		return StoredObject{}, ErrInvalidStoreRequest
	}
	content, descriptor, exists, err := store.port.ReadControlObject(ctx, store.identity, name)
	if err != nil {
		return StoredObject{}, err
	}
	if !exists {
		return StoredObject{}, fmt.Errorf("%w: %s", ErrObjectNotFound, name)
	}
	return StoredObject{Descriptor: descriptor, Content: content}, nil
}

func (store *PortControlStore) CompareAndSwap(ctx context.Context, name ControlObjectName, expected Generation, content []byte) (ObjectDescriptor, error) {
	if store == nil || store.port == nil || name.value == "" || expected == 0 {
		return ObjectDescriptor{}, ErrInvalidStoreRequest
	}
	return store.port.UploadIfGenerationMatch(ctx, store.identity, name, expected, content)
}

var _ ControlStore = (*PortControlStore)(nil)

func timePointer(value time.Time) *time.Time { return &value }
