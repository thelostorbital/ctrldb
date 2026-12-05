// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/workflow"
)

var (
	ErrBootstrapRecoveryRequired = errors.New("bootstrap recovery required")
	ErrBootstrapReleasePending   = errors.New("bootstrap lock release pending")
	ErrBootstrapLockLost         = errors.New("bootstrap lock lost")
)

const bootstrapStatusLockLost = "LOCK_LOST"

type BootstrapCoordinatorOptions struct {
	Directory          StateDirectory
	Envelope           BootstrapEnvelopeV2
	Holder             BootstrapHolderV1
	AcquisitionID      string
	CLIVersion         string
	Clock              func() time.Time
	Ticker             OwnershipTicker
	AuditCreator       BootstrapAuditCreator
	ControlObserver    BootstrapControlObserver
	AuditStore         AuditEvidenceStore
	ControlStore       ControlStore
	MutationPort       BootstrapMutationPort
	LifecyclePort      BootstrapLifecycleMutationPort
	PermissionProver   BootstrapPermissionProver
	PendingHarnessSeed isolation.HarnessStateSeed
}

type BootstrapRunResult struct {
	Status           string
	Lifecycle        []domain.BootstrapLifecycleState
	AcquisitionID    string
	FinalLock        BootstrapLockHandleV2
	ReleaseResult    RecordRefV1
	CompletionRecord RecordRefV1
	Ownership        *OwnershipManager
}

type BootstrapCoordinator struct {
	options     BootstrapCoordinatorOptions
	plan        bootstrap.CompiledPlan
	intents     map[string]bootstrap.StepIntent
	audit       *AuditProtocolStore
	lock        *BoundEnvironmentLockStore
	bridge      *BoundPendingHarnessBridge
	journal     *bootstrapLifecycleJournal
	manager     *OwnershipManager
	owner       BootstrapOwnerV1
	ownerRef    RecordRefV1
	approvalRef RecordRefV1
	pending     isolation.HarnessStateV1
}

func NewBootstrapCoordinator(options BootstrapCoordinatorOptions) (*BootstrapCoordinator, error) {
	if options.Clock == nil || options.AuditCreator == nil || options.ControlObserver == nil ||
		options.AuditStore == nil || options.ControlStore == nil ||
		options.MutationPort == nil || options.LifecyclePort == nil || options.PermissionProver == nil ||
		options.CLIVersion == "" || !validHolder(options.Holder) ||
		!sessionIDPattern.MatchString(options.AcquisitionID) ||
		options.AcquisitionID == options.Holder.SessionID {
		return nil, invalidBootstrapRecord("coordinator options")
	}
	envelope, envelopeJSON, err := VerifyBootstrapEnvelopeV2(options.Envelope)
	if err != nil || len(envelopeJSON) == 0 {
		return nil, invalidBootstrapRecord("coordinator envelope")
	}
	options.Envelope = envelope
	plan, err := bootstrap.ParseCompiledPlan(options.Envelope.Plan)
	if err != nil {
		return nil, invalidBootstrapRecord("coordinator compiled plan")
	}
	if plan.RequiresStepPermissionEvidence() {
		if _, ok := options.MutationPort.(BootstrapControlCreator); !ok {
			return nil, invalidBootstrapRecord("control creation port")
		}
	}
	if options.Holder.Account != options.Envelope.ApprovingHuman {
		return nil, invalidBootstrapRecord("coordinator holder")
	}
	intents := make(map[string]bootstrap.StepIntent)
	for _, intent := range plan.Intents() {
		if _, exists := intents[intent.StepID]; exists {
			return nil, invalidBootstrapRecord("duplicate coordinator intent")
		}
		intents[intent.StepID] = intent
	}
	lockStore, err := NewEnvironmentLockStore(options.ControlStore, options.Envelope.Environment)
	if err != nil {
		return nil, err
	}
	auditStore, err := NewAuditProtocolStore(options.AuditStore, options.Envelope, options.ControlStore)
	if err != nil {
		return nil, err
	}
	bridge, err := NewPendingHarnessBridge(options.ControlStore, options.AuditStore, options.Envelope)
	if err != nil {
		return nil, err
	}
	return &BootstrapCoordinator{
		options: options,
		plan:    plan,
		intents: intents,
		audit:   auditStore,
		lock:    lockStore,
		bridge:  bridge,
	}, nil
}

func (coordinator *BootstrapCoordinator) Run(ctx context.Context) (BootstrapRunResult, error) {
	result := BootstrapRunResult{
		Status:        "RECOVERY_REQUIRED",
		Lifecycle:     []domain.BootstrapLifecycleState{domain.BootstrapLifecycleLocalSealed},
		AcquisitionID: coordinator.options.AcquisitionID,
	}
	if ctx == nil {
		return result, ErrInvalidStoreRequest
	}
	envelope, err := EnsureBootstrapEnvelopeV2(coordinator.options.Directory, coordinator.options.Envelope)
	if err != nil {
		return result, coordinator.recovery(err)
	}
	coordinator.options.Envelope = envelope
	firstJournal, err := workflow.DecodeJournalEntry(envelope.FirstJournalEntry)
	if err != nil {
		return result, coordinator.recovery(err)
	}
	coordinator.journal = &bootstrapLifecycleJournal{
		audit:      coordinator.options.AuditStore,
		envelope:   envelope,
		sequence:   1,
		clock:      coordinator.options.Clock,
		state:      domain.BootstrapLifecycleLocalSealed,
		recordedAt: firstJournal.RecordedAt,
	}

	auditObserved, err := coordinator.options.AuditCreator.ObserveExactAuditBucket(ctx)
	if err != nil {
		return result, coordinator.recovery(fmt.Errorf("audit bucket absence: %w", err))
	}
	controlObserved, err := coordinator.options.ControlObserver.ObserveExactControlBucket(ctx)
	if err != nil {
		return result, coordinator.recovery(fmt.Errorf("control bucket absence: %w", err))
	}
	k1aObservation, err := coordinator.initialBucketObservation(auditObserved, controlObserved)
	if err != nil {
		return result, coordinator.recovery(err)
	}
	if err := coordinator.ensureBeforeDeadline(k1aObservation.validUntil); err != nil {
		return result, coordinator.recovery(err)
	}
	auditBucket, err := coordinator.options.AuditCreator.CreateExactAuditBucket(ctx)
	if err != nil {
		return result, coordinator.recovery(err)
	}
	if err := coordinator.validateCreatedAuditBucket(auditBucket, auditObserved); err != nil {
		return result, coordinator.recovery(err)
	}

	k1aClaim, k1aWriter, err := coordinator.claimFromObservation(
		ctx,
		"k1a-audit-handoff",
		k1aObservation,
	)
	if err != nil {
		return result, coordinator.recovery(err)
	}
	packageRefs, err := coordinator.writeRemotePackage(ctx)
	if err != nil {
		return result, coordinator.recovery(err)
	}
	coordinator.approvalRef = packageRefs.approval
	if err := coordinator.ensureClaimDispatch(k1aClaim); err != nil {
		return result, coordinator.recovery(err)
	}
	k1aOutcome, err := coordinator.options.MutationPort.ExecuteK1aAfterBucket(
		ctx,
		k1aClaim,
		K1aRequest{
			Created:     auditBucket,
			EnvelopeRef: packageRefs.envelope,
			ApprovalRef: packageRefs.approval,
			PlanRef:     packageRefs.plan,
			JournalRef:  packageRefs.journal,
		},
	)
	if err != nil {
		return result, coordinator.recovery(coordinator.failClaim(ctx, k1aWriter, k1aClaim, err))
	}
	if _, err := coordinator.writeSuccessResult(ctx, k1aWriter, k1aClaim, []BootstrapResultResourceV1{k1aOutcome.Resource}); err != nil {
		return result, coordinator.recovery(err)
	}
	if err := coordinator.verifyK1aEvidence(ctx, true); err != nil {
		return result, coordinator.recovery(err)
	}
	if err := coordinator.advanceLifecycle(ctx, domain.BootstrapLifecycleAuditDurable, &result); err != nil {
		return result, coordinator.recovery(err)
	}

	owner := BootstrapOwnerV1{
		Schema:                BootstrapOwnerSchemaV1,
		Project:               envelope.Project,
		Environment:           envelope.Environment,
		WorkflowID:            envelope.WorkflowID,
		OperationID:           envelope.OperationID,
		PlanID:                envelope.PlanID,
		PlanV1Hash:            envelope.PlanV1Hash,
		PlanDocumentSHA256:    envelope.PlanDocumentSHA256,
		ContractHash:          envelope.ContractHash,
		EnvelopeSHA256:        envelope.EnvelopeSHA256,
		EnvelopeBindingSHA256: envelope.EnvelopeBindingSHA256,
		Epoch:                 1,
		Holder:                coordinator.options.Holder,
		AuthorizationRef:      coordinator.approvalRef,
		StartPhase:            string(domain.BootstrapLifecyclePrelockOwner),
	}
	owner, _, err = SealBootstrapOwnerV1(owner)
	if err != nil {
		return result, coordinator.recovery(err)
	}
	ownerRef, err := coordinator.audit.ElectEpochOne(ctx, owner)
	if err != nil {
		return result, coordinator.recovery(err)
	}
	coordinator.owner, coordinator.ownerRef = owner, ownerRef
	manager, err := NewOwnershipManager(OwnershipManagerOptions{
		// Ownership is safety maintenance. Caller cancellation stops new
		// bootstrap dispatch but must not silently stop heartbeats or release
		// exclusion while recovery/quiescence is unresolved.
		Context:    context.WithoutCancel(ctx),
		Envelope:   envelope,
		Owner:      owner,
		OwnerRef:   ownerRef,
		OwnerStore: coordinator.audit,
		LockStore:  coordinator.lock,
		Clock:      coordinator.options.Clock,
		Ticker:     coordinator.options.Ticker,
		CLIVersion: coordinator.options.CLIVersion,
	})
	if err != nil {
		return result, coordinator.recovery(err)
	}
	coordinator.manager = manager
	result.Ownership = manager
	if err := coordinator.advanceLifecycle(ctx, domain.BootstrapLifecyclePrelockOwner, &result); err != nil {
		return result, coordinator.recovery(err)
	}

	k2Request := K2Request{}
	if coordinator.plan.RequiresStepPermissionEvidence() {
		creator, ok := coordinator.options.MutationPort.(BootstrapControlCreator)
		if !ok {
			return result, coordinator.recovery(invalidBootstrapRecord("control creation port"))
		}
		claim, writer, err := coordinator.claim(ctx, "k2c-control-create")
		if err != nil {
			return result, coordinator.recovery(err)
		}
		if err := coordinator.ensureClaimDispatch(claim); err != nil {
			return result, coordinator.recovery(err)
		}
		created, err := creator.CreateControlBucket(ctx, claim)
		if err != nil {
			return result, coordinator.recovery(coordinator.failClaim(ctx, writer, claim, err))
		}
		if created.Bucket.Identity.Name != envelope.ControlBucket || created.Bucket.Identity.Project != envelope.Project ||
			created.Bucket.Identity.Location != envelope.AuditBucketLocation || created.Bucket.Generation <= 0 ||
			created.Bucket.Metageneration <= 0 || !validUTC(created.Bucket.TimeCreated) || created.Bucket.TimeCreated.Before(claim.Record.ObservedAt) ||
			!sha256Pattern.MatchString(created.Bucket.Fingerprint) || created.Bucket.Fingerprint != created.Resource.ProviderDescriptorSHA256 || created.Resource.Outcome != ResultCreated {
			return result, coordinator.recovery(coordinator.failClaim(ctx, writer, claim, invalidBootstrapRecord("control creation identity")))
		}
		if _, err := coordinator.writeSuccessResult(ctx, writer, claim, []BootstrapResultResourceV1{created.Resource}); err != nil {
			return result, coordinator.recovery(err)
		}
		k2Request.Created = &created.Bucket
	}
	k2Claim, k2Writer, err := coordinator.claim(ctx, "k2-control-bucket")
	if err != nil {
		return result, coordinator.recovery(err)
	}
	if err := coordinator.ensureClaimDispatch(k2Claim); err != nil {
		return result, coordinator.recovery(err)
	}
	k2Outcome, err := coordinator.options.MutationPort.ExecuteK2(ctx, k2Claim, k2Request)
	if err != nil {
		return result, coordinator.recovery(coordinator.failClaim(ctx, k2Writer, k2Claim, err))
	}
	if _, err := coordinator.writeSuccessResult(ctx, k2Writer, k2Claim, []BootstrapResultResourceV1{k2Outcome.Resource}); err != nil {
		return result, coordinator.recovery(err)
	}
	if err := coordinator.advanceLifecycle(ctx, domain.BootstrapLifecycleControlVerified, &result); err != nil {
		return result, coordinator.recovery(err)
	}

	k2lClaim, k2lWriter, err := coordinator.claim(ctx, "k2l-bootstrap-lock")
	if err != nil {
		return result, coordinator.recovery(err)
	}
	at := coordinator.options.Clock().UTC()
	held, err := NewHeldLockRecordV2(
		envelope,
		coordinator.options.Holder,
		coordinator.options.AcquisitionID,
		at,
		coordinator.authorizationDeadline(k2lClaim),
		coordinator.options.CLIVersion,
	)
	if err != nil {
		return result, coordinator.recovery(err)
	}
	if err := coordinator.ensureClaimDispatch(k2lClaim); err != nil {
		return result, coordinator.recovery(err)
	}
	k2lHandle, err := coordinator.options.MutationPort.CreateK2LLock(ctx, k2lClaim, HeldLockCreate{Record: held})
	if err != nil {
		return result, coordinator.recovery(coordinator.failClaim(ctx, k2lWriter, k2lClaim, err))
	}
	if _, err := coordinator.writeSuccessResult(ctx, k2lWriter, k2lClaim, coordinator.resultResources(k2lClaim, k2lHandle.Descriptor, ResultCreated)); err != nil {
		return result, coordinator.recovery(err)
	}
	firstRenewal, err := coordinator.manager.Adopt(ctx, k2lHandle)
	if err != nil {
		return result, coordinator.recovery(err)
	}

	k2hClaim, k2hWriter, err := coordinator.claim(ctx, "k2h-lock-adoption")
	if err != nil {
		return result, coordinator.recovery(err)
	}
	pending, err := coordinator.pendingHarness(k2lHandle.Descriptor.Generation)
	if err != nil {
		return result, coordinator.recovery(err)
	}
	if err := coordinator.ensureClaimDispatch(k2hClaim); err != nil {
		return result, coordinator.recovery(err)
	}
	pendingRef, err := coordinator.bridge.CreateAndVerifyPending(ctx, k2hClaim, pending)
	if err != nil {
		return result, coordinator.recovery(coordinator.failClaim(ctx, k2hWriter, k2hClaim, err))
	}
	_, latestOwnerHeartbeat, _, err := coordinator.manager.Snapshot(ctx)
	if err != nil {
		return result, coordinator.recovery(coordinator.failClaim(ctx, k2hWriter, k2hClaim, err))
	}
	adoptedAt := coordinator.options.Clock().UTC()
	for _, providerTime := range []time.Time{
		ownerRef.Descriptor.TimeCreated,
		latestOwnerHeartbeat.Descriptor.TimeCreated,
		k2lHandle.Descriptor.TimeCreated,
		firstRenewal.Descriptor.TimeCreated,
		pendingRef.Descriptor.TimeCreated,
	} {
		if adoptedAt.Before(providerTime) {
			return result, coordinator.recovery(coordinator.failClaim(
				ctx,
				k2hWriter,
				k2hClaim,
				invalidBootstrapRecord("adoption provider time regression"),
			))
		}
	}
	adoption, _, err := SealBootstrapLockAdoptedV1(BootstrapLockAdoptedV1{
		Schema:                        BootstrapLockAdoptedSchemaV1,
		Project:                       envelope.Project,
		Environment:                   envelope.Environment,
		WorkflowID:                    envelope.WorkflowID,
		OperationID:                   envelope.OperationID,
		PlanID:                        envelope.PlanID,
		PlanV1Hash:                    envelope.PlanV1Hash,
		PlanDocumentSHA256:            envelope.PlanDocumentSHA256,
		ContractHash:                  envelope.ContractHash,
		EnvelopeSHA256:                envelope.EnvelopeSHA256,
		EnvelopeBindingSHA256:         envelope.EnvelopeBindingSHA256,
		OwnerRef:                      ownerRef.Name,
		OwnerSHA256:                   owner.RecordSHA256,
		OwnerEpoch:                    owner.Epoch,
		HolderSessionID:               owner.Holder.SessionID,
		LockRef:                       mustControlObjectName(coordinator.lock.name),
		Lock:                          k2lHandle.Descriptor,
		LockSHA256:                    k2lHandle.SHA256,
		AcquisitionID:                 k2lHandle.Record.AcquisitionID,
		FirstLockHeartbeat:            firstRenewal.Descriptor,
		FirstLockHeartbeatSHA256:      firstRenewal.SHA256,
		PendingHarnessRef:             pendingRef,
		PendingHarnessIntegritySHA256: pending.IntegritySHA256(),
		AdoptedAt:                     adoptedAt,
	})
	if err != nil {
		return result, coordinator.recovery(coordinator.failClaim(ctx, k2hWriter, k2hClaim, err))
	}
	if err := coordinator.ensureClaimDispatch(k2hClaim); err != nil {
		return result, coordinator.recovery(coordinator.failClaim(ctx, k2hWriter, k2hClaim, err))
	}
	adoptionRef, err := coordinator.bridge.CreateAndVerifyAdoption(ctx, adoption)
	if err != nil {
		return result, coordinator.recovery(coordinator.failClaim(ctx, k2hWriter, k2hClaim, err))
	}
	if err := coordinator.bridge.Retire(); err != nil {
		return result, coordinator.recovery(coordinator.failClaim(ctx, k2hWriter, k2hClaim, err))
	}
	if err := coordinator.manager.CompleteAdoption(ctx); err != nil {
		return result, coordinator.recovery(coordinator.failClaim(ctx, k2hWriter, k2hClaim, err))
	}
	coordinator.pending = pending
	k2hResources, err := coordinator.resultResourcesByID(k2hClaim, map[string]ProviderObjectDescriptorV1{
		"environment-lock": firstRenewal.Descriptor,
		"pending-harness":  pendingRef.Descriptor,
		"control-adoption": adoptionRef.Descriptor,
	}, map[string]string{
		"environment-lock": ResultDesired,
		"pending-harness":  ResultCreated,
		"control-adoption": ResultCreated,
	})
	if err != nil {
		return result, coordinator.recovery(err)
	}
	if _, err := coordinator.writeSuccessResult(ctx, k2hWriter, k2hClaim, k2hResources); err != nil {
		return result, coordinator.recovery(err)
	}
	if err := coordinator.advanceLifecycle(ctx, domain.BootstrapLifecycleNormalLockAdopted, &result); err != nil {
		return result, coordinator.recovery(err)
	}

	return coordinator.runAfterAdoption(ctx, result)
}

func (coordinator *BootstrapCoordinator) runAfterAdoption(
	ctx context.Context,
	result BootstrapRunResult,
) (BootstrapRunResult, error) {
	if err := coordinator.verifyK1aEvidence(ctx, false); err != nil {
		return coordinator.failed(result, err)
	}
	if err := coordinator.executeGenericStep(ctx, "k1b-audit-retention-lock"); err != nil {
		return coordinator.failed(result, err)
	}
	if err := coordinator.advanceLifecycle(ctx, domain.BootstrapLifecycleRetentionLocked, &result); err != nil {
		return coordinator.failed(result, err)
	}

	if _, err := coordinator.manager.RenewNow(ctx); err != nil {
		return coordinator.failed(result, coordinator.classifyLockFailure("permission-continuity before K3", err))
	}
	if err := coordinator.executeGenericStep(ctx, "k3-bucket-iam"); err != nil {
		return coordinator.failed(result, fmt.Errorf("permission-continuity K3: %w", err))
	}
	if _, err := coordinator.manager.RenewNow(ctx); err != nil {
		return coordinator.failed(result, coordinator.classifyLockFailure("permission-continuity after K3", err))
	}
	if err := coordinator.advanceLifecycle(ctx, domain.BootstrapLifecycleFoundationLocked, &result); err != nil {
		return coordinator.failed(result, err)
	}

	if err := coordinator.executeK4(ctx); err != nil {
		return coordinator.failed(result, err)
	}
	if err := coordinator.executeK5(ctx); err != nil {
		return coordinator.failed(result, err)
	}
	if err := coordinator.advanceLifecycle(ctx, domain.BootstrapLifecycleExecuting, &result); err != nil {
		return coordinator.failed(result, err)
	}

	for _, stepID := range []string{
		"t1-network",
		"t2-subnet",
		"t3-nat",
		"t4-firewall",
		"t5-identities",
		"t6-control-prefix",
		"t7-nightly-wipe",
	} {
		if err := coordinator.executeGenericStep(ctx, stepID); err != nil {
			return coordinator.failed(result, err)
		}
	}
	if err := coordinator.executeT8(ctx); err != nil {
		return coordinator.failed(result, err)
	}
	lock, _, _, err := coordinator.manager.Snapshot(ctx)
	if err != nil {
		return coordinator.failed(result, coordinator.classifyLockFailure("documentation lock snapshot", err))
	}
	if err := coordinator.options.LifecyclePort.Document(ctx, coordinator.options.Envelope, lock); err != nil {
		return coordinator.failed(result, err)
	}
	if _, err := documentVerifiedBootstrap(ctx, coordinator.options.Directory, coordinator.options.AuditStore, coordinator.options.ControlStore, coordinator.options.Envelope, false); err != nil {
		return coordinator.failed(result, err)
	}
	quiescent, err := coordinator.options.LifecyclePort.ProviderQuiescent(ctx)
	if err != nil || !quiescent {
		return coordinator.failed(result, providerQuiescenceError("provider quiescence", quiescent, err))
	}
	if err := coordinator.advanceLifecycle(ctx, domain.BootstrapLifecycleDrainingOrTerminal, &result); err != nil {
		return coordinator.failed(result, err)
	}

	releaseClaim, releaseWriter, err := coordinator.claim(ctx, "terminal-lock-release")
	if err != nil {
		return result, coordinator.recovery(err)
	}
	// Quiescence and permission reads may outlive the earlier inventory check.
	// Recheck cleanup immediately before the release dispatch boundary.
	if err := requireNoBootstrapCleanup(ctx, coordinator.options.AuditStore, coordinator.options.Envelope); err != nil {
		return result, coordinator.recovery(err)
	}
	if err := coordinator.ensureClaimDispatch(releaseClaim); err != nil {
		return result, coordinator.recovery(err)
	}
	released, err := coordinator.manager.Release(ctx)
	if err != nil {
		failure := coordinator.failClaim(ctx, releaseWriter, releaseClaim, err)
		return result, fmt.Errorf("%w: %v", ErrBootstrapReleasePending, failure)
	}
	releaseRef, err := coordinator.writeSuccessResult(
		ctx,
		releaseWriter,
		releaseClaim,
		coordinator.resultResources(releaseClaim, released.Descriptor, ResultDesired),
	)
	if err != nil {
		return result, fmt.Errorf("%w: release result: %v", ErrBootstrapReleasePending, err)
	}
	if err := coordinator.options.LifecyclePort.Document(ctx, coordinator.options.Envelope, released); err != nil {
		return result, fmt.Errorf("%w: release documentation: %v", ErrBootstrapReleasePending, err)
	}
	quiescent, err = coordinator.options.LifecyclePort.ProviderQuiescent(ctx)
	if err != nil || !quiescent {
		return result, fmt.Errorf("%w: %v", ErrBootstrapReleasePending, providerQuiescenceError("final quiescence", quiescent, err))
	}
	terminal, err := documentVerifiedBootstrap(ctx, coordinator.options.Directory, coordinator.options.AuditStore, coordinator.options.ControlStore, coordinator.options.Envelope, true)
	if err != nil || !equalCanonicalValue(terminal.FinalLock, released) || terminal.ReleaseResult != releaseRef {
		return result, fmt.Errorf("%w: terminal evidence verification", ErrBootstrapReleasePending)
	}
	if err := coordinator.options.LifecyclePort.Finalize(ctx, coordinator.options.Envelope, released, releaseRef); err != nil {
		return result, fmt.Errorf("%w: final operation record: %v", ErrBootstrapReleasePending, err)
	}
	completion, err := coordinator.recordCompletion(ctx, terminal)
	if err != nil {
		return result, fmt.Errorf("%w: completion record: %v", ErrBootstrapReleasePending, err)
	}
	result.CompletionRecord = completion
	result.Status = string(domain.OperationComplete)
	result.FinalLock = released
	result.ReleaseResult = releaseRef
	return result, nil
}

func (coordinator *BootstrapCoordinator) verifyK1aEvidence(ctx context.Context, exactSingletons bool) error {
	envelope := coordinator.options.Envelope
	_, envelopeJSON, err := VerifyBootstrapEnvelopeV2(envelope)
	if err != nil {
		return err
	}
	if err := verifyAuditObjectBytes(ctx, coordinator.options.AuditStore, mustEnvelopeName(envelope), envelopeJSON); err != nil {
		return err
	}
	approvalJSON, err := json.Marshal(envelope.Approval)
	if err != nil {
		return err
	}
	approvalName, _ := BootstrapApprovalObjectName(envelope.Environment, envelope.OperationID)
	planName, _ := PlanObjectName(envelope.Environment, envelope.PlanID)
	if err := verifyAuditObjectBytes(ctx, coordinator.options.AuditStore, approvalName, approvalJSON); err != nil {
		return err
	}
	if err := verifyAuditObjectBytes(ctx, coordinator.options.AuditStore, planName, envelope.Plan); err != nil {
		return err
	}
	type singletonEvidence struct {
		prefix TypedAuditPrefix
		name   AuditObjectName
	}
	expected := make([]singletonEvidence, 0, 3)
	claimsPrefix, _ := BootstrapClaimsPrefix(envelope.Environment, envelope.OperationID)
	claimName, _ := BootstrapClaimObjectName(envelope.Environment, envelope.OperationID, "k1a-audit-handoff", 1)
	expected = append(expected, singletonEvidence{claimsPrefix, claimName})
	resultsPrefix, _ := BootstrapResultsPrefix(envelope.Environment, envelope.OperationID)
	resultName, _ := BootstrapResultObjectName(envelope.Environment, envelope.OperationID, "k1a-audit-handoff", 1)
	expected = append(expected, singletonEvidence{resultsPrefix, resultName})
	stepsPrefix, _ := BootstrapStepsPrefix(envelope.Environment, envelope.OperationID)
	firstEntry, err := workflow.DecodeJournalEntry(envelope.FirstJournalEntry)
	if err != nil {
		return err
	}
	firstName, _ := JournalEntryObjectName(envelope.Environment, firstEntry)
	expected = append(expected, singletonEvidence{stepsPrefix, firstName})
	for _, item := range expected {
		names, listErr := coordinator.options.AuditStore.List(ctx, item.prefix)
		if listErr != nil || exactSingletons && (len(names) != 1 || names[0] != item.name) ||
			!exactSingletons && !slices.Contains(names, item.name) {
			return invalidBootstrapRecord("K1a exhaustive evidence")
		}
	}
	return nil
}

func (coordinator *BootstrapCoordinator) executeGenericStep(ctx context.Context, stepID string) error {
	claim, writer, err := coordinator.claim(ctx, stepID)
	if err != nil {
		return err
	}
	if err := coordinator.ensureClaimDispatch(claim); err != nil {
		return err
	}
	outcome, err := coordinator.options.LifecyclePort.ExecuteClaimedStep(ctx, claim)
	if err != nil {
		return coordinator.failClaimWithEvidence(ctx, writer, claim, err, outcome.Resources)
	}
	_, err = coordinator.writeSuccessResult(ctx, writer, claim, outcome.Resources)
	return err
}

func (coordinator *BootstrapCoordinator) executeK4(ctx context.Context) error {
	claim, writer, err := coordinator.claim(ctx, "k4-seed-control")
	if err != nil {
		return err
	}
	if err := coordinator.ensureClaimDispatch(claim); err != nil {
		return err
	}
	seeds, err := SeedControlStoreV2(ctx, coordinator.options.ControlStore, coordinator.options.Envelope, coordinator.options.Clock().UTC())
	if err != nil {
		return coordinator.failClaim(ctx, writer, claim, err)
	}
	if len(seeds) != 3 {
		return invalidBootstrapRecord("K4 seed count")
	}
	resources := make([]BootstrapResultResourceV1, len(seeds))
	for index, seed := range seeds {
		descriptorHash, err := hashCanonicalJSON(ProviderDescriptor(seed.Descriptor))
		if err != nil {
			return err
		}
		resources[index] = BootstrapResultResourceV1{
			ResourceID:               claim.Record.Resources[index].ResourceID,
			ProviderID:               claim.Record.Resources[index].ProviderID,
			Outcome:                  ResultCreated,
			ObservedStateFingerprint: claim.Record.Resources[index].DesiredStateFingerprint,
			ProviderDescriptorSHA256: descriptorHash,
		}
		if seed.Preexisting {
			resources[index].Outcome = ResultDesired
		}
	}
	_, err = coordinator.writeSuccessResult(ctx, writer, claim, resources)
	return err
}

func (coordinator *BootstrapCoordinator) executeK5(ctx context.Context) error {
	claim, writer, err := coordinator.claim(ctx, "k5-lock-continuity")
	if err != nil {
		return err
	}
	if err := coordinator.ensureClaimDispatch(claim); err != nil {
		return err
	}
	handle, err := coordinator.manager.ProveContinuity(ctx)
	if err != nil {
		return coordinator.classifyLockFailure(
			"K5 continuity",
			coordinator.failClaim(ctx, writer, claim, err),
		)
	}
	_, err = coordinator.writeSuccessResult(ctx, writer, claim, coordinator.resultResources(claim, handle.Descriptor, ResultDesired))
	return err
}

func (coordinator *BootstrapCoordinator) executeT8(ctx context.Context) error {
	claim, writer, err := coordinator.claim(ctx, "t8-isolation-gate")
	if err != nil {
		return err
	}
	if err := coordinator.ensureClaimDispatch(claim); err != nil {
		return err
	}
	outcome, evidence, err := coordinator.options.LifecyclePort.ExecuteT8(ctx, claim)
	if err != nil {
		return coordinator.failClaim(ctx, writer, claim, err)
	}
	opened, err := coordinator.pending.OpenAfterT8(evidence, coordinator.options.Clock().UTC())
	if err != nil {
		return coordinator.failClaim(ctx, writer, claim, err)
	}
	name := HarnessStateObjectName()
	current, err := coordinator.options.ControlStore.Read(ctx, name)
	if err != nil || current.Descriptor.Generation == 0 {
		return coordinator.failClaim(ctx, writer, claim, invalidBootstrapRecord("T8 pending harness read"))
	}
	currentState, err := isolation.ParseHarnessStateV1(current.Content)
	if err != nil || currentState.IntegritySHA256() != coordinator.pending.IntegritySHA256() {
		return coordinator.failClaim(ctx, writer, claim, invalidBootstrapRecord("T8 pending harness binding"))
	}
	openedJSON, err := opened.CanonicalJSON()
	if err != nil {
		return coordinator.failClaim(ctx, writer, claim, err)
	}
	if err := coordinator.ensureClaimDispatch(claim); err != nil {
		return coordinator.failClaim(ctx, writer, claim, err)
	}
	descriptor, err := coordinator.options.ControlStore.CompareAndSwap(
		ctx,
		name,
		current.Descriptor.Generation,
		openedJSON,
	)
	if err != nil {
		return coordinator.failClaim(ctx, writer, claim, err)
	}
	readback, err := coordinator.options.ControlStore.Read(ctx, name)
	if err != nil || readback.Descriptor != descriptor ||
		!descriptor.MatchesContent(openedJSON) || !bytes.Equal(readback.Content, openedJSON) {
		return coordinator.failClaim(ctx, writer, claim, invalidBootstrapRecord("T8 harness transition readback"))
	}
	coordinator.pending = opened
	_, err = coordinator.writeSuccessResult(ctx, writer, claim, outcome.Resources)
	return err
}

func (coordinator *BootstrapCoordinator) observe(
	ctx context.Context,
	stepID string,
) (intentObservation, error) {
	intent, ok := coordinator.intents[stepID]
	if !ok {
		return intentObservation{}, invalidBootstrapRecord("missing sealed intent")
	}
	expected := make([]ExpectedObservationV2, len(intent.ResourceIDs))
	for index, resourceID := range intent.ResourceIDs {
		matches := 0
		for _, observation := range coordinator.options.Envelope.ExpectedObservations {
			if observation.ResourceID == resourceID {
				expected[index] = observation
				matches++
			}
		}
		if matches != 1 {
			return intentObservation{}, invalidBootstrapRecord("intent observation binding")
		}
	}
	revision, observedAt, validUntil, resources, err := coordinator.options.LifecyclePort.ObserveIntent(ctx, stepID, expected)
	if err != nil {
		return intentObservation{}, err
	}
	if !sha256Pattern.MatchString(revision) || !validUTC(observedAt) || !validUTC(validUntil) ||
		!observedAt.Before(validUntil) || len(resources) != len(expected) ||
		!coordinator.options.Clock().UTC().Before(validUntil) {
		return intentObservation{}, invalidBootstrapRecord("fresh intent observation")
	}
	for index := range resources {
		if resources[index].ResourceID != expected[index].ResourceID ||
			resources[index].ProviderID != expected[index].ProviderID {
			return intentObservation{}, invalidBootstrapRecord("intent observation order")
		}
	}
	return intentObservation{
		revision:   revision,
		observedAt: observedAt,
		validUntil: validUntil,
		resources:  resources,
	}, nil
}

func (coordinator *BootstrapCoordinator) initialBucketObservation(
	audit BucketObservation,
	control BucketObservation,
) (intentObservation, error) {
	envelope := coordinator.options.Envelope
	expectedIdentities := []BucketIdentity{
		{Name: envelope.AuditBucket, Project: envelope.Project, Location: envelope.AuditBucketLocation},
		{Name: envelope.ControlBucket, Project: envelope.Project, Location: envelope.AuditBucketLocation},
	}
	observations := []BucketObservation{audit, control}
	for index, observation := range observations {
		if observation.Exists || observation.Identity != expectedIdentities[index] ||
			!sha256Pattern.MatchString(observation.Fingerprint) ||
			!sha256Pattern.MatchString(observation.Revision) ||
			!validUTC(observation.ObservedAt) || !validUTC(observation.ValidUntil) ||
			!observation.ObservedAt.Before(observation.ValidUntil) ||
			!coordinator.options.Clock().UTC().Before(observation.ValidUntil) {
			return intentObservation{}, invalidBootstrapRecord("initial bucket absence observation")
		}
	}
	intent, ok := coordinator.intents["k1a-audit-handoff"]
	if !ok || len(intent.ResourceIDs) != 1 || intent.ResourceIDs[0] != "audit-bucket" {
		return intentObservation{}, invalidBootstrapRecord("K1a sealed resource")
	}
	var resource ExpectedObservationV2
	matches := 0
	for _, candidate := range envelope.ExpectedObservations {
		if candidate.ResourceID == intent.ResourceIDs[0] {
			resource = candidate
			matches++
		}
	}
	if matches != 1 {
		return intentObservation{}, invalidBootstrapRecord("K1a envelope observation")
	}
	resource.ObservationClass = ObservationAbsent
	resource.ObservationFingerprint = audit.Fingerprint
	return intentObservation{
		revision: audit.Revision, observedAt: audit.ObservedAt, validUntil: audit.ValidUntil,
		resources: []ExpectedObservationV2{resource},
	}, nil
}

func (coordinator *BootstrapCoordinator) validateCreatedAuditBucket(
	descriptor BucketDescriptor,
	observation BucketObservation,
) error {
	expected := BucketIdentity{
		Name:     coordinator.options.Envelope.AuditBucket,
		Project:  coordinator.options.Envelope.Project,
		Location: coordinator.options.Envelope.AuditBucketLocation,
	}
	if descriptor.Identity != expected || descriptor.Generation <= 0 || descriptor.Metageneration <= 0 ||
		!validUTC(descriptor.TimeCreated) || descriptor.TimeCreated.Before(observation.ObservedAt) ||
		!sha256Pattern.MatchString(descriptor.Fingerprint) {
		return invalidBootstrapRecord("created audit bucket descriptor")
	}
	return nil
}

func (coordinator *BootstrapCoordinator) ensureBeforeDeadline(values ...time.Time) error {
	now := coordinator.options.Clock().UTC()
	if !validUTC(now) || !now.Before(coordinator.minimumDeadline(values...)) {
		return ErrEnvelopeExpired
	}
	return nil
}

func (coordinator *BootstrapCoordinator) ensureClaimDispatch(claim VerifiedPhaseClaim) error {
	now := coordinator.options.Clock().UTC()
	if !validUTC(now) || now.Before(claim.Record.ClaimedAt) ||
		!now.Before(coordinator.claimDispatchDeadline(claim.Record)) {
		return ErrEnvelopeExpired
	}
	return nil
}

type intentObservation struct {
	revision   string
	observedAt time.Time
	validUntil time.Time
	resources  []ExpectedObservationV2
}

func (coordinator *BootstrapCoordinator) claim(
	ctx context.Context,
	stepID string,
) (VerifiedPhaseClaim, PhaseResultWriter, error) {
	observation, err := coordinator.observe(ctx, stepID)
	if err != nil {
		return VerifiedPhaseClaim{}, nil, err
	}
	return coordinator.claimFromObservation(ctx, stepID, observation)
}

func (coordinator *BootstrapCoordinator) claimFromObservation(
	ctx context.Context,
	stepID string,
	observation intentObservation,
) (VerifiedPhaseClaim, PhaseResultWriter, error) {
	intent, ok := coordinator.intents[stepID]
	if !ok {
		return VerifiedPhaseClaim{}, nil, invalidBootstrapRecord("claim sealed intent")
	}
	approvalName, err := BootstrapApprovalObjectName(
		coordinator.options.Envelope.Environment,
		coordinator.options.Envelope.OperationID,
	)
	if err != nil {
		return VerifiedPhaseClaim{}, nil, err
	}
	// Permission evaluation may take long enough for ownership or resource
	// evidence to expire. Check cancellation, evidence, and authority again
	// after it returns, before writing any claim.
	proof, err := coordinator.options.PermissionProver.ProveStepPermissions(ctx, coordinator.plan, stepID)
	if err != nil {
		return VerifiedPhaseClaim{}, nil, fmt.Errorf("step permission proof: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return VerifiedPhaseClaim{}, nil, err
	}
	now := coordinator.options.Clock().UTC()
	if err := bootstrap.ValidateStepPermissionEvidence(coordinator.plan, stepID, proof, now); err != nil {
		return VerifiedPhaseClaim{}, nil, err
	}
	if proof.ObservedAt.Before(observation.observedAt) {
		return VerifiedPhaseClaim{}, nil, invalidBootstrapRecord("permission proof predates observation")
	}
	authority, err := coordinator.currentAuthority(ctx, stepID)
	if err != nil {
		return VerifiedPhaseClaim{}, nil, err
	}
	now = coordinator.options.Clock().UTC()
	if _, err := bootstrap.ClaimEvidenceDeadline(coordinator.plan, stepID, &proof, observation.observedAt, observation.validUntil, coordinator.options.Envelope.Approval.ValidUntil, now); err != nil {
		return VerifiedPhaseClaim{}, nil, err
	}
	claim, err := coordinator.audit.CreateAndVerifyClaim(ctx, StoragePhaseAuthorization{
		Phase:                 intent.Kind,
		StepID:                intent.StepID,
		Attempt:               1,
		Authority:             authority,
		ApprovalRef:           approvalName.String(),
		Approval:              coordinator.options.Envelope.Approval,
		ExecutingIdentity:     intent.ExecutingIdentity,
		PermissionEvidence:    &proof,
		ObservationRevision:   observation.revision,
		ObservedAt:            observation.observedAt,
		ObservationValidUntil: observation.validUntil,
		Resources:             observation.resources,
		ClaimedAt:             now,
	})
	if err != nil {
		return VerifiedPhaseClaim{}, nil, err
	}
	writer, err := coordinator.audit.ArmResultWriter(claim)
	if err != nil {
		return VerifiedPhaseClaim{}, nil, err
	}
	return claim, writer, nil
}

func (coordinator *BootstrapCoordinator) currentAuthority(
	ctx context.Context,
	stepID string,
) (ClaimAuthorityV1, error) {
	if stepID == "k1a-audit-handoff" {
		return ClaimAuthorityV1{Kind: AuthorityApproval}, nil
	}
	handle, heartbeat, mode, err := coordinator.manager.Snapshot(ctx)
	if err != nil {
		if mode == string(ownershipLockV2) {
			return ClaimAuthorityV1{}, coordinator.classifyLockFailure("claim authority snapshot", err)
		}
		return ClaimAuthorityV1{}, err
	}
	ownerDescriptor := coordinator.ownerRef.Descriptor
	heartbeatDescriptor := heartbeat.Descriptor
	authority := ClaimAuthorityV1{
		Kind:                 AuthorityBootstrapOwner,
		OwnerRef:             coordinator.ownerRef.Name,
		Owner:                &ownerDescriptor,
		OwnerSHA256:          coordinator.owner.RecordSHA256,
		OwnerHeartbeatRef:    heartbeat.Name,
		OwnerHeartbeat:       &heartbeatDescriptor,
		OwnerHeartbeatSHA256: heartbeat.RecordSHA256,
		OwnerEpoch:           coordinator.owner.Epoch,
		HolderSessionID:      coordinator.owner.Holder.SessionID,
	}
	if stepID == "k2c-control-create" || stepID == "k2-control-bucket" || stepID == "k2l-bootstrap-lock" {
		if mode != string(ownershipPrelock) {
			return ClaimAuthorityV1{}, invalidBootstrapRecord("pre-lock claim mode")
		}
		return authority, nil
	}
	if mode != string(ownershipPrelock) && mode != string(ownershipLockV2) {
		return ClaimAuthorityV1{}, invalidBootstrapRecord("lock claim mode")
	}
	if handle.Record.State != LockStateHeld {
		return ClaimAuthorityV1{}, invalidBootstrapRecord("lock claim handle")
	}
	lockDescriptor := handle.Descriptor
	authority.Kind = AuthorityLockV2
	authority.LockRef = coordinator.lock.name.String()
	authority.Lock = &lockDescriptor
	authority.LockSHA256 = handle.SHA256
	authority.AcquisitionID = handle.Record.AcquisitionID
	return authority, nil
}

func (coordinator *BootstrapCoordinator) minimumDeadline(values ...time.Time) time.Time {
	deadlines := []time.Time{
		coordinator.plan.Plan().ExpiresAt,
		coordinator.options.Envelope.Approval.ValidUntil,
		coordinator.plan.Binding().ValidUntil,
		coordinator.plan.PermissionEvidence().ValidUntil,
	}
	deadlines = append(deadlines, values...)
	minimum := deadlines[0]
	for _, deadline := range deadlines[1:] {
		if deadline.Before(minimum) {
			minimum = deadline
		}
	}
	return minimum
}

func (coordinator *BootstrapCoordinator) authorizationDeadline(claim VerifiedPhaseClaim) time.Time {
	if coordinator.plan.RequiresStepPermissionEvidence() {
		// Maintaining exclusion is not permission to dispatch a provider mutation.
		return earliestTime(coordinator.plan.Plan().ExpiresAt, coordinator.options.Envelope.Approval.ValidUntil)
	}
	return coordinator.minimumDeadline(claim.Record.EvidenceValidUntil())
}

func (coordinator *BootstrapCoordinator) claimDispatchDeadline(claim BootstrapPhaseClaimV1) time.Time {
	deadline, err := bootstrap.ClaimEvidenceDeadline(coordinator.plan, claim.StepID, claim.PermissionEvidence, claim.ObservedAt, claim.ObservationValidUntil, claim.Approval.ValidUntil, claim.ClaimedAt)
	if err != nil {
		return time.Time{}
	}
	return deadline
}

type remotePackageRefs struct {
	envelope RecordRefV1
	approval RecordRefV1
	plan     RecordRefV1
	journal  RecordRefV1
}

func (coordinator *BootstrapCoordinator) writeRemotePackage(ctx context.Context) (remotePackageRefs, error) {
	envelope := coordinator.options.Envelope
	_, envelopeJSON, err := VerifyBootstrapEnvelopeV2(envelope)
	if err != nil {
		return remotePackageRefs{}, err
	}
	approvalJSON, err := json.Marshal(envelope.Approval)
	if err != nil {
		return remotePackageRefs{}, err
	}
	planJSON := append([]byte(nil), envelope.Plan...)
	journalJSON := append([]byte(nil), envelope.FirstJournalEntry...)
	envelopeName, err := BootstrapEnvelopeObjectName(envelope.Environment, envelope.OperationID)
	if err != nil {
		return remotePackageRefs{}, err
	}
	approvalName, err := BootstrapApprovalObjectName(envelope.Environment, envelope.OperationID)
	if err != nil {
		return remotePackageRefs{}, err
	}
	planName, err := PlanObjectName(envelope.Environment, envelope.PlanID)
	if err != nil {
		return remotePackageRefs{}, err
	}
	journalEntry, err := workflow.DecodeJournalEntry(journalJSON)
	if err != nil {
		return remotePackageRefs{}, err
	}
	journalName, err := JournalEntryObjectName(envelope.Environment, journalEntry)
	if err != nil {
		return remotePackageRefs{}, err
	}
	envelopeRef, err := createAndVerifyAuditBytes(
		ctx,
		coordinator.options.AuditStore,
		envelopeName,
		envelopeJSON,
		envelope.EnvelopeSHA256,
	)
	if err != nil {
		return remotePackageRefs{}, err
	}
	approvalRef, err := createAndVerifyAuditBytes(
		ctx,
		coordinator.options.AuditStore,
		approvalName,
		approvalJSON,
		envelope.Approval.RecordSHA256,
	)
	if err != nil {
		return remotePackageRefs{}, err
	}
	planRef, err := createAndVerifyAuditBytes(
		ctx,
		coordinator.options.AuditStore,
		planName,
		planJSON,
		envelope.PlanDocumentSHA256,
	)
	if err != nil {
		return remotePackageRefs{}, err
	}
	journalHash := sha256.Sum256(journalJSON)
	journalRef, err := createAndVerifyAuditBytes(
		ctx,
		coordinator.options.AuditStore,
		journalName,
		journalJSON,
		hex.EncodeToString(journalHash[:]),
	)
	if err != nil {
		return remotePackageRefs{}, err
	}
	return remotePackageRefs{
		envelope: envelopeRef,
		approval: approvalRef,
		plan:     planRef,
		journal:  journalRef,
	}, nil
}

func createAndVerifyAuditBytes(
	ctx context.Context,
	store AuditStore,
	name AuditObjectName,
	content []byte,
	recordHash string,
) (RecordRefV1, error) {
	if store == nil || len(content) == 0 || !sha256Pattern.MatchString(recordHash) {
		return RecordRefV1{}, ErrInvalidStoreRequest
	}
	descriptor, err := store.Create(ctx, name, content)
	if err != nil {
		return RecordRefV1{}, err
	}
	object, err := store.Read(ctx, name)
	if err != nil || object.Descriptor != descriptor ||
		!descriptor.MatchesContent(content) || !bytes.Equal(object.Content, content) {
		return RecordRefV1{}, invalidBootstrapRecord("audit package readback")
	}
	return RecordRefV1{
		Name:         name.String(),
		Descriptor:   ProviderDescriptor(descriptor),
		RecordSHA256: recordHash,
	}, nil
}

func (coordinator *BootstrapCoordinator) writeSuccessResult(
	ctx context.Context,
	writer PhaseResultWriter,
	claim VerifiedPhaseClaim,
	resources []BootstrapResultResourceV1,
) (RecordRefV1, error) {
	if len(resources) != len(claim.Record.Resources) {
		return RecordRefV1{}, invalidBootstrapRecord("result resource count")
	}
	for index := range resources {
		if resources[index].ResourceID != claim.Record.Resources[index].ResourceID ||
			resources[index].ProviderID != claim.Record.Resources[index].ProviderID {
			return RecordRefV1{}, invalidBootstrapRecord("result resource binding")
		}
	}
	result := BootstrapPhaseResultV1{
		Schema:                BootstrapPhaseResultSchemaV1,
		Project:               claim.Record.Project,
		Environment:           claim.Record.Environment,
		WorkflowID:            claim.Record.WorkflowID,
		OperationID:           claim.Record.OperationID,
		PlanID:                claim.Record.PlanID,
		PlanV1Hash:            claim.Record.PlanV1Hash,
		PlanDocumentSHA256:    claim.Record.PlanDocumentSHA256,
		ContractHash:          claim.Record.ContractHash,
		EnvelopeSHA256:        claim.Record.EnvelopeSHA256,
		EnvelopeBindingSHA256: claim.Record.EnvelopeBindingSHA256,
		Phase:                 claim.Record.Phase,
		StepID:                claim.Record.StepID,
		Attempt:               claim.Record.Attempt,
		ClaimRef:              claim.Ref.Name,
		Claim:                 claim.Ref.Descriptor,
		ClaimSHA256:           claim.Record.RecordSHA256,
		Outcome:               aggregateSuccessfulOutcome(resources),
		CallIssued:            true,
		Resources:             resources,
		ErrorClass:            ResultErrorNone,
		NextLifecycleState:    ResultContinue,
		RecordedAt:            coordinator.options.Clock().UTC(),
	}
	return writer.CreateAndVerifyResult(context.WithoutCancel(ctx), result)
}

func aggregateSuccessfulOutcome(resources []BootstrapResultResourceV1) string {
	for _, resource := range resources {
		if resource.Outcome == ResultCreated {
			return ResultCreated
		}
	}
	return ResultDesired
}

// failClaim records the conservative terminal evidence for an error returned
// after a claimed capability was invoked. A generation conflict is known;
// every other error is treated as issuance-ambiguous and therefore unknown.
func (coordinator *BootstrapCoordinator) failClaim(
	ctx context.Context,
	writer PhaseResultWriter,
	claim VerifiedPhaseClaim,
	cause error,
) error {
	return coordinator.failClaimWithEvidence(ctx, writer, claim, cause, nil)
}

func (coordinator *BootstrapCoordinator) failClaimWithEvidence(
	ctx context.Context,
	writer PhaseResultWriter,
	claim VerifiedPhaseClaim,
	cause error,
	evidence []BootstrapResultResourceV1,
) error {
	outcome, errorClass := ResultUnknown, ResultErrorUnknown
	if errors.Is(cause, ErrPreconditionFailed) {
		outcome, errorClass = ResultConflict, ResultErrorConflict
	}
	resources := make([]BootstrapResultResourceV1, len(claim.Record.Resources))
	for index, resource := range claim.Record.Resources {
		resources[index] = BootstrapResultResourceV1{
			ResourceID: resource.ResourceID, ProviderID: resource.ProviderID,
			Outcome: outcome, ObservedStateFingerprint: resource.DesiredStateFingerprint,
		}
	}
	if len(evidence) != 0 {
		if len(evidence) != len(resources) {
			return errors.Join(cause, invalidBootstrapRecord("failure evidence count"))
		}
		for index, supplied := range evidence {
			if supplied.ResourceID != resources[index].ResourceID || supplied.ProviderID != resources[index].ProviderID ||
				supplied.ObservedStateFingerprint != resources[index].ObservedStateFingerprint {
				return errors.Join(cause, invalidBootstrapRecord("failure evidence binding"))
			}
			// Evidence cannot change the conservative failure disposition.
			resources[index].NetworkCreation = supplied.NetworkCreation
			if supplied.ServiceAccountCreation != nil {
				creation := *supplied.ServiceAccountCreation
				resources[index].ServiceAccountCreation = &creation
			}
		}
	}
	result := BootstrapPhaseResultV1{
		Schema: BootstrapPhaseResultSchemaV1, Project: claim.Record.Project,
		Environment: claim.Record.Environment, WorkflowID: claim.Record.WorkflowID,
		OperationID: claim.Record.OperationID, PlanID: claim.Record.PlanID,
		PlanV1Hash: claim.Record.PlanV1Hash, PlanDocumentSHA256: claim.Record.PlanDocumentSHA256,
		ContractHash: claim.Record.ContractHash, EnvelopeSHA256: claim.Record.EnvelopeSHA256,
		EnvelopeBindingSHA256: claim.Record.EnvelopeBindingSHA256, Phase: claim.Record.Phase,
		StepID: claim.Record.StepID, Attempt: claim.Record.Attempt, ClaimRef: claim.Ref.Name,
		Claim: claim.Ref.Descriptor, ClaimSHA256: claim.Record.RecordSHA256,
		Outcome: outcome, CallIssued: true, Resources: resources, ErrorClass: errorClass,
		NextLifecycleState: ResultRecoveryRequired, RecordedAt: coordinator.options.Clock().UTC(),
	}
	if _, err := writer.CreateAndVerifyResult(context.WithoutCancel(ctx), result); err != nil {
		return errors.Join(cause, fmt.Errorf("failure result: %w", err))
	}
	return cause
}

func (coordinator *BootstrapCoordinator) resultResources(
	claim VerifiedPhaseClaim,
	descriptor ProviderObjectDescriptorV1,
	outcome string,
) []BootstrapResultResourceV1 {
	descriptorHash, _ := hashCanonicalJSON(descriptor)
	result := make([]BootstrapResultResourceV1, len(claim.Record.Resources))
	for index, resource := range claim.Record.Resources {
		result[index] = BootstrapResultResourceV1{
			ResourceID:               resource.ResourceID,
			ProviderID:               resource.ProviderID,
			Outcome:                  outcome,
			ObservedStateFingerprint: resource.DesiredStateFingerprint,
			ProviderDescriptorSHA256: descriptorHash,
		}
	}
	return result
}

func (coordinator *BootstrapCoordinator) resultResourcesByID(
	claim VerifiedPhaseClaim,
	descriptors map[string]ProviderObjectDescriptorV1,
	outcomes map[string]string,
) ([]BootstrapResultResourceV1, error) {
	if len(descriptors) != len(claim.Record.Resources) || len(outcomes) != len(claim.Record.Resources) {
		return nil, invalidBootstrapRecord("result descriptor set")
	}
	result := make([]BootstrapResultResourceV1, len(claim.Record.Resources))
	for index, resource := range claim.Record.Resources {
		descriptor, exists := descriptors[resource.ResourceID]
		outcome, hasOutcome := outcomes[resource.ResourceID]
		if !exists || !hasOutcome || !validDescriptor(descriptor) ||
			(outcome != ResultCreated && outcome != ResultDesired) {
			return nil, invalidBootstrapRecord("result descriptor binding")
		}
		descriptorHash, err := hashCanonicalJSON(descriptor)
		if err != nil {
			return nil, err
		}
		result[index] = BootstrapResultResourceV1{
			ResourceID: resource.ResourceID, ProviderID: resource.ProviderID,
			Outcome: outcome, ObservedStateFingerprint: resource.DesiredStateFingerprint,
			ProviderDescriptorSHA256: descriptorHash,
		}
	}
	return result, nil
}

func (coordinator *BootstrapCoordinator) pendingHarness(lockGeneration uint64) (isolation.HarnessStateV1, error) {
	seed := coordinator.options.PendingHarnessSeed
	sealed := coordinator.plan.Plan()
	fingerprints, err := bootstrap.HarnessFingerprints(coordinator.plan)
	if err != nil {
		return isolation.HarnessStateV1{}, invalidBootstrapRecord("pending harness fingerprints")
	}
	seed.ProjectID = sealed.ProjectID
	seed.Environment = sealed.Environment
	seed.EnvironmentClass = string(sealed.EnvironmentClass)
	seed.ManifestHash = coordinator.plan.Binding().ManifestHash
	seed.ApprovedPlan = isolation.PlanIdentity{ID: sealed.PlanID, Hash: sealed.PlanHash}
	seed.OperationID = coordinator.options.Envelope.OperationID
	seed.BootstrapEnvelopeHash = coordinator.options.Envelope.EnvelopeSHA256
	seed.ControlRecordGeneration = lockGeneration
	seed.Resources = fingerprints
	seed.CleanupCapabilities = coordinator.plan.CleanupCapabilities()
	seed.ApprovedAt = coordinator.options.Envelope.Approval.ApprovedAt
	seed.ApprovalValidUntil = coordinator.options.Envelope.Approval.ValidUntil
	seed.BootstrapSteps = nil
	seed.RollbackSteps = nil
	for _, intent := range coordinator.plan.Intents() {
		seed.BootstrapSteps = append(seed.BootstrapSteps, intent.StepID)
	}
	for _, step := range sealed.Steps {
		if step.FailureBehavior == domain.FailureRollback {
			seed.RollbackSteps = append(seed.RollbackSteps, step.ID)
		}
	}
	slices.Sort(seed.BootstrapSteps)
	slices.Sort(seed.RollbackSteps)
	return isolation.NewPendingHarnessStateV1(seed)
}

func (coordinator *BootstrapCoordinator) advanceLifecycle(
	ctx context.Context,
	next domain.BootstrapLifecycleState,
	result *BootstrapRunResult,
) error {
	if err := coordinator.journal.Advance(ctx, next); err != nil {
		return err
	}
	result.Lifecycle = append(result.Lifecycle, next)
	return nil
}

func (coordinator *BootstrapCoordinator) recovery(err error) error {
	if err == nil {
		err = errors.New("unclassified bootstrap failure")
	}
	return errors.Join(ErrBootstrapRecoveryRequired, err)
}

func (coordinator *BootstrapCoordinator) failed(
	result BootstrapRunResult,
	err error,
) (BootstrapRunResult, error) {
	if errors.Is(err, ErrBootstrapLockLost) {
		result.Status = bootstrapStatusLockLost
		return result, err
	}
	return result, coordinator.recovery(err)
}

func (coordinator *BootstrapCoordinator) classifyLockFailure(scope string, err error) error {
	if errors.Is(err, ErrPreconditionFailed) {
		return fmt.Errorf("%w: %s: %v", ErrBootstrapLockLost, scope, err)
	}
	return fmt.Errorf("%s: %w", scope, err)
}

func providerQuiescenceError(scope string, quiescent bool, err error) error {
	if err != nil {
		return fmt.Errorf("%s: %w", scope, err)
	}
	if !quiescent {
		return fmt.Errorf("%s: provider reports active calls", scope)
	}
	return nil
}

type bootstrapLifecycleJournal struct {
	audit      AuditStore
	envelope   BootstrapEnvelopeV2
	sequence   uint64
	clock      func() time.Time
	state      domain.BootstrapLifecycleState
	recordedAt time.Time
}

func (journal *bootstrapLifecycleJournal) Advance(
	ctx context.Context,
	next domain.BootstrapLifecycleState,
) error {
	if journal == nil || journal.audit == nil || journal.clock == nil ||
		!journal.state.Next(next) {
		return invalidBootstrapRecord("lifecycle transition")
	}
	recordedAt := journal.clock().UTC()
	if !validUTC(recordedAt) || recordedAt.Before(journal.recordedAt) {
		return invalidBootstrapRecord("lifecycle clock regression")
	}
	journal.sequence++
	entry := domain.JournalEntry{
		Schema:             domain.JournalSchemaV1,
		OperationID:        journal.envelope.OperationID,
		PlanID:             journal.envelope.PlanID,
		ContractHash:       journal.envelope.ContractHash,
		Sequence:           journal.sequence,
		Kind:               domain.JournalEntryBootstrapLifecycle,
		RecordedAt:         recordedAt,
		OperationState:     domain.OperationDiscover,
		BootstrapLifecycle: &next,
	}
	encoded, err := workflow.EncodeJournalEntry(entry)
	if err != nil {
		return err
	}
	name, err := JournalEntryObjectName(journal.envelope.Environment, entry)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(encoded)
	if _, err := createAndVerifyAuditBytes(
		ctx,
		journal.audit,
		name,
		encoded,
		hex.EncodeToString(digest[:]),
	); err != nil {
		return err
	}
	journal.state = next
	journal.recordedAt = recordedAt
	return nil
}

func mustControlObjectName(name ControlObjectName) string { return name.String() }
