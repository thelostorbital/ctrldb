// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"time"

	"github.com/thelostorbital/ctrldb/internal/isolation"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

type BucketObservation struct {
	Exists      bool
	Identity    BucketIdentity
	Fingerprint string
	ObservedAt  time.Time
	ValidUntil  time.Time
	Revision    string
}

type BucketDescriptor struct {
	Generation     int64
	Identity       BucketIdentity
	Metageneration int64
	TimeCreated    time.Time
	Fingerprint    string
}

type BootstrapAuditCreator interface {
	ObserveExactAuditBucket(context.Context) (BucketObservation, error)
	CreateExactAuditBucket(context.Context) (BucketDescriptor, error)
}

type BootstrapControlObserver interface {
	ObserveExactControlBucket(context.Context) (BucketObservation, error)
}

type K1aRequest struct {
	Created     BucketDescriptor
	EnvelopeRef RecordRefV1
	ApprovalRef RecordRefV1
	PlanRef     RecordRefV1
	JournalRef  RecordRefV1
}

type K1aObservation struct {
	Resource BootstrapResultResourceV1
}

type K2Request struct {
	Created *BucketDescriptor
}

type ControlCreationObservation struct {
	Resource BootstrapResultResourceV1
	Bucket   BucketDescriptor
}

// BootstrapControlCreator supplies a separate project-authorized insert for
// staged plans. Its original descriptor is carried into configuration.
type BootstrapControlCreator interface {
	CreateControlBucket(context.Context, VerifiedPhaseClaim) (ControlCreationObservation, error)
}

type K2Observation struct {
	Resource BootstrapResultResourceV1
}

type HeldLockCreate struct {
	Record LockRecordV2
}

type BootstrapMutationPort interface {
	ExecuteK1aAfterBucket(context.Context, VerifiedPhaseClaim, K1aRequest) (K1aObservation, error)
	ExecuteK2(context.Context, VerifiedPhaseClaim, K2Request) (K2Observation, error)
	CreateK2LLock(context.Context, VerifiedPhaseClaim, HeldLockCreate) (BootstrapLockHandleV2, error)
}

type ClaimedStepObservation struct {
	Resources []BootstrapResultResourceV1
}

type BootstrapLifecycleMutationPort interface {
	ObserveIntent(context.Context, string, []ExpectedObservationV2) (string, time.Time, time.Time, []ExpectedObservationV2, error)
	ExecuteClaimedStep(context.Context, VerifiedPhaseClaim) (ClaimedStepObservation, error)
	ExecuteT8(context.Context, VerifiedPhaseClaim) (ClaimedStepObservation, isolation.T8Evidence, error)
	Document(context.Context, BootstrapEnvelopeV2, BootstrapLockHandleV2) error
	ProviderQuiescent(context.Context) (bool, error)
	Finalize(context.Context, BootstrapEnvelopeV2, BootstrapLockHandleV2, RecordRefV1) error
}

// BootstrapPermissionProver reads current permission decisions for the exact
// sealed step. It cannot replace resource observations or ownership admission.
type BootstrapPermissionProver interface {
	ProveStepPermissions(context.Context, bootstrap.CompiledPlan, string) (bootstrap.PermissionEvidence, error)
}
