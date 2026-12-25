// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/workflow"
)

var ErrBootstrapStoragePortRejected = errors.New("gcp bootstrap storage port rejected")

type BootstrapStorageMutationPortOptions struct {
	Envelope      control.BootstrapEnvelopeV2
	Configuration config.HarnessConfiguration
	Storage       *StorageClient
}

// BootstrapStorageMutationPort is the verified-claim provider adapter for the
// coordinator's K1a, K2, and K2L mutations. Initial audit-bucket creation is
// deliberately excluded because it precedes the first remote claim.
type BootstrapStorageMutationPort struct {
	envelope      control.BootstrapEnvelopeV2
	configuration config.HarnessConfiguration
	storage       *StorageClient
	target        StorageTarget
}

var _ control.BootstrapMutationPort = (*BootstrapStorageMutationPort)(nil)
var _ control.BootstrapControlCreator = (*BootstrapStorageMutationPort)(nil)

func NewBootstrapStorageMutationPort(options BootstrapStorageMutationPortOptions) (*BootstrapStorageMutationPort, error) {
	if options.Storage == nil {
		return nil, bootstrapStoragePortError("storage client")
	}
	envelope, _, err := control.VerifyBootstrapEnvelopeV2(options.Envelope)
	if err != nil {
		return nil, bootstrapStoragePortError("envelope")
	}
	options.Envelope = envelope
	plan, err := bootstrap.ParseCompiledPlan(options.Envelope.Plan)
	if err != nil || !lifecycleConfigurationMatches(plan.DesiredState(), options.Configuration, options.Envelope.ApprovingHuman) {
		return nil, bootstrapStoragePortError("configuration")
	}
	return &BootstrapStorageMutationPort{
		envelope: options.Envelope, configuration: options.Configuration, storage: options.Storage,
		target: StorageTarget{Account: options.Envelope.ApprovingHuman, Configuration: options.Configuration},
	}, nil
}

func (port *BootstrapStorageMutationPort) ExecuteK1aAfterBucket(
	ctx context.Context,
	claim control.VerifiedPhaseClaim,
	request control.K1aRequest,
) (control.K1aObservation, error) {
	if port == nil || ctx == nil || !port.validK1aRefs(request) {
		return control.K1aObservation{}, bootstrapStoragePortError("K1a request")
	}
	session, err := port.storage.AuthorizeVerifiedClaim(claim, port.envelope, port.target)
	if err != nil {
		return control.K1aObservation{}, err
	}
	identity := port.auditIdentity()
	readOriginal := func() (control.BucketState, error) {
		state, exists, err := session.DescribeBucket(ctx, identity.Name)
		if err != nil {
			return control.BucketState{}, err
		}
		if !exists || state.Identity != request.Created.Identity || state.Generation != request.Created.Generation ||
			!state.TimeCreated.Equal(request.Created.TimeCreated) || !admissibleAuditBootstrapBucket(state, identity) {
			return control.BucketState{}, bootstrapStoragePortError("K1a original audit incarnation")
		}
		return state, nil
	}
	state, err := readOriginal()
	if err != nil {
		return control.K1aObservation{}, err
	}
	if !state.Versioning {
		if err := session.EnableVersioning(ctx, identity); err != nil {
			return control.K1aObservation{}, err
		}
		state, err = readOriginal()
		if err != nil {
			return control.K1aObservation{}, err
		}
	}
	if state.LifecycleArchiveAfterDay == 0 {
		if err := session.ConfigureArchiveLifecycle(ctx, identity); err != nil {
			return control.K1aObservation{}, err
		}
	}
	state, err = readOriginal()
	if err != nil || !exactAuditBootstrapBucket(state, identity) {
		return control.K1aObservation{}, bootstrapStoragePortError("K1a verification")
	}
	resource, err := storageResultResource(claim, state, control.ResultCreated)
	return control.K1aObservation{Resource: resource}, err
}

// CreateControlBucket performs only insertion and original-identity readback.
// Configuration waits for a separately persisted resource-scoped claim.
func (port *BootstrapStorageMutationPort) CreateControlBucket(ctx context.Context, claim control.VerifiedPhaseClaim) (control.ControlCreationObservation, error) {
	if port == nil || ctx == nil || claim.Record.StepID != "k2c-control-create" {
		return control.ControlCreationObservation{}, bootstrapStoragePortError("control creation request")
	}
	session, err := port.storage.AuthorizeVerifiedClaim(claim, port.envelope, port.target)
	if err != nil {
		return control.ControlCreationObservation{}, err
	}
	original, err := session.createControlBucket(ctx, port.controlIdentity())
	if err != nil {
		return control.ControlCreationObservation{}, err
	}
	if !admissibleControlBootstrapBucket(original, port.controlIdentity()) {
		return control.ControlCreationObservation{}, bootstrapStoragePortError("control insertion state")
	}
	resource, err := storageResultResource(claim, original, control.ResultCreated)
	if err != nil {
		return control.ControlCreationObservation{}, err
	}
	return control.ControlCreationObservation{Resource: resource, Bucket: control.BucketDescriptor{
		Identity: original.Identity, Generation: original.Generation, Metageneration: original.Metageneration,
		TimeCreated: original.TimeCreated, Fingerprint: resource.ProviderDescriptorSHA256,
	}}, nil
}

func (port *BootstrapStorageMutationPort) ExecuteK2(
	ctx context.Context,
	claim control.VerifiedPhaseClaim,
	request control.K2Request,
) (control.K2Observation, error) {
	if port == nil || ctx == nil {
		return control.K2Observation{}, bootstrapStoragePortError("K2 request")
	}
	session, err := port.storage.AuthorizeVerifiedClaim(claim, port.envelope, port.target)
	if err != nil {
		return control.K2Observation{}, err
	}
	identity := port.controlIdentity()
	state, exists, err := session.DescribeBucket(ctx, identity.Name)
	if err != nil {
		return control.K2Observation{}, err
	}
	if session.controlConfigureOnly {
		created := request.Created
		if created == nil || !exists || created.Identity != identity || state.Generation != created.Generation || !state.TimeCreated.Equal(created.TimeCreated) {
			return control.K2Observation{}, bootstrapStoragePortError("K2 original control incarnation")
		}
	}
	outcome := control.ResultDesired
	original := state
	if !exists {
		original, err = session.createControlBucket(ctx, identity)
		if err != nil {
			return control.K2Observation{}, err
		}
		outcome = control.ResultCreated
	} else if !admissibleControlBootstrapBucket(state, identity) {
		return control.K2Observation{}, bootstrapStoragePortError("K2 control baseline")
	}
	state, exists, err = session.DescribeBucket(ctx, identity.Name)
	if err != nil || !exists || state.Generation != original.Generation || !state.TimeCreated.Equal(original.TimeCreated) {
		return control.K2Observation{}, bootstrapStoragePortError("K2 control bucket")
	}
	if !state.Versioning {
		if err := session.EnableVersioning(ctx, identity); err != nil {
			return control.K2Observation{}, err
		}
		state, exists, err = session.DescribeBucket(ctx, identity.Name)
	}
	if err != nil || !exists || state.Generation != original.Generation || !state.TimeCreated.Equal(original.TimeCreated) || !exactControlBootstrapBucket(state, identity) {
		return control.K2Observation{}, bootstrapStoragePortError("K2 verification")
	}
	resource, err := storageResultResource(claim, state, outcome)
	return control.K2Observation{Resource: resource}, err
}

func (port *BootstrapStorageMutationPort) CreateK2LLock(
	ctx context.Context,
	claim control.VerifiedPhaseClaim,
	request control.HeldLockCreate,
) (control.BootstrapLockHandleV2, error) {
	if port == nil || ctx == nil {
		return control.BootstrapLockHandleV2{}, bootstrapStoragePortError("K2L request")
	}
	session, err := port.storage.AuthorizeVerifiedClaim(claim, port.envelope, port.target)
	if err != nil {
		return control.BootstrapLockHandleV2{}, err
	}
	store := control.NewPortControlStore(session, port.controlIdentity())
	lock, err := control.NewEnvironmentLockStore(store, port.configuration.Environment())
	if err != nil {
		return control.BootstrapLockHandleV2{}, err
	}
	return lock.CreateHeld(ctx, request.Record)
}

func (port *BootstrapStorageMutationPort) auditIdentity() control.BucketIdentity {
	return control.BucketIdentity{Name: port.configuration.AuditBucket(), Project: port.configuration.Project(), Location: port.configuration.Region()}
}

func (port *BootstrapStorageMutationPort) controlIdentity() control.BucketIdentity {
	return control.BucketIdentity{Name: port.configuration.ControlBucket(), Project: port.configuration.Project(), Location: port.configuration.Region()}
}

func exactAuditBootstrapBucket(state control.BucketState, identity control.BucketIdentity) bool {
	return auditFoundationBucket(state, identity) && state.RetentionSeconds == 0 && !state.RetentionLocked
}

func admissibleAuditBootstrapBucket(state control.BucketState, identity control.BucketIdentity) bool {
	return state.Identity == identity && state.UniformBucketLevelAccess &&
		state.PublicAccessPrevention == control.PublicAccessPreventionEnforced && state.StorageClass == control.AuditStorageClass &&
		state.RetentionSeconds == 0 && !state.RetentionLocked && !state.LifecycleDeleteRule &&
		(state.LifecycleArchiveAfterDay == 0 || state.LifecycleArchiveAfterDay == control.AuditArchiveAfterDays) &&
		state.Metageneration > 0 && validStorageProviderTime(state.TimeCreated)
}

func auditFoundationBucket(state control.BucketState, identity control.BucketIdentity) bool {
	return state.Identity == identity && state.UniformBucketLevelAccess &&
		state.PublicAccessPrevention == control.PublicAccessPreventionEnforced && state.StorageClass == control.AuditStorageClass &&
		state.Versioning && state.LifecycleArchiveAfterDay == control.AuditArchiveAfterDays && !state.LifecycleDeleteRule &&
		state.Metageneration > 0 && validStorageProviderTime(state.TimeCreated)
}

func exactControlBootstrapBucket(state control.BucketState, identity control.BucketIdentity) bool {
	return admissibleControlBootstrapBucket(state, identity) && state.Versioning
}

func admissibleControlBootstrapBucket(state control.BucketState, identity control.BucketIdentity) bool {
	return state.Identity == identity && state.UniformBucketLevelAccess &&
		state.PublicAccessPrevention == control.PublicAccessPreventionEnforced && state.StorageClass == control.AuditStorageClass &&
		state.RetentionSeconds == 0 && !state.RetentionLocked && state.LifecycleArchiveAfterDay == 0 && !state.LifecycleDeleteRule &&
		state.SoftDeleteSeconds == controlSoftDeleteSeconds && state.Metageneration > 0 && validStorageProviderTime(state.TimeCreated)
}

func storageResultResource(
	claim control.VerifiedPhaseClaim,
	state control.BucketState,
	outcome string,
) (control.BootstrapResultResourceV1, error) {
	if len(claim.Record.Resources) != 1 || (outcome != control.ResultCreated && outcome != control.ResultDesired) {
		return control.BootstrapResultResourceV1{}, bootstrapStoragePortError("result binding")
	}
	if state.Generation <= 0 {
		return control.BootstrapResultResourceV1{}, bootstrapStoragePortError("missing bucket generation")
	}
	descriptor, err := bucketStateDescriptor(state)
	if err != nil {
		return control.BootstrapResultResourceV1{}, bootstrapStoragePortError("result descriptor")
	}
	expected := claim.Record.Resources[0]
	return control.BootstrapResultResourceV1{
		ResourceID: expected.ResourceID, ProviderID: expected.ProviderID, Outcome: outcome,
		ObservedStateFingerprint: expected.DesiredStateFingerprint, ProviderDescriptorSHA256: descriptor,
	}, nil
}

func (port *BootstrapStorageMutationPort) validK1aRefs(request control.K1aRequest) bool {
	if request.Created.Identity != port.auditIdentity() || request.Created.Generation <= 0 || request.Created.Metageneration <= 0 ||
		!validStorageProviderTime(request.Created.TimeCreated) || !storageSHA256Pattern.MatchString(request.Created.Fingerprint) {
		return false
	}
	envelopeName, envelopeErr := control.BootstrapEnvelopeObjectName(port.envelope.Environment, port.envelope.OperationID)
	approvalName, approvalErr := control.BootstrapApprovalObjectName(port.envelope.Environment, port.envelope.OperationID)
	planName, planErr := control.PlanObjectName(port.envelope.Environment, port.envelope.PlanID)
	first, journalErr := workflow.DecodeJournalEntry(port.envelope.FirstJournalEntry)
	journalName, journalNameErr := control.JournalEntryObjectName(port.envelope.Environment, first)
	if envelopeErr != nil || approvalErr != nil || planErr != nil || journalErr != nil || journalNameErr != nil {
		return false
	}
	expected := []struct {
		ref  control.RecordRefV1
		name string
	}{
		{request.EnvelopeRef, envelopeName.String()}, {request.ApprovalRef, approvalName.String()},
		{request.PlanRef, planName.String()}, {request.JournalRef, journalName.String()},
	}
	for _, item := range expected {
		ref := item.ref
		if ref.Name != item.name || ref.Descriptor.Generation == 0 || ref.Descriptor.Size <= 0 ||
			!validStorageProviderTime(ref.Descriptor.TimeCreated) || !storageSHA256Pattern.MatchString(ref.RecordSHA256) {
			return false
		}
	}
	return true
}

func validStorageProviderTime(value time.Time) bool {
	if value.IsZero() {
		return false
	}
	_, offset := value.Zone()
	return offset == 0
}

func bootstrapStoragePortError(source string) error {
	return fmt.Errorf("%w: %s", ErrBootstrapStoragePortRejected, source)
}
