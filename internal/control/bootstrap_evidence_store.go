// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

type StoragePhaseAuthorization struct {
	Phase                 bootstrap.IntentKind
	StepID                string
	Attempt               uint32
	Authority             ClaimAuthorityV1
	ApprovalRef           string
	Approval              BootstrapApprovalProofV2
	ExecutingIdentity     domain.ExecutionIdentity
	ObservationRevision   string
	ObservedAt            time.Time
	ObservationValidUntil time.Time
	PermissionEvidence    *bootstrap.PermissionEvidence
	Resources             []ExpectedObservationV2
	ClaimedAt             time.Time
}

type VerifiedPhaseClaim struct {
	Record BootstrapPhaseClaimV1
	Bytes  []byte
	Ref    RecordRefV1
}

type PhaseClaimStore interface {
	CreateAndVerifyClaim(context.Context, StoragePhaseAuthorization) (VerifiedPhaseClaim, error)
	ArmResultWriter(VerifiedPhaseClaim) (PhaseResultWriter, error)
}

type PhaseResultWriter interface {
	CreateAndVerifyResult(context.Context, BootstrapPhaseResultV1) (RecordRefV1, error)
}

type BootstrapOwnerStore interface {
	ElectEpochOne(context.Context, BootstrapOwnerV1) (RecordRefV1, error)
	AppendHeartbeat(context.Context, BootstrapHeartbeatV1) (RecordRefV1, error)
}

type AuditProtocolStore struct {
	audit    AuditStore
	evidence AuditEvidenceStore
	control  ControlStore
	envelope BootstrapEnvelopeV2
	intents  map[string]bootstrap.StepIntent
	plan     bootstrap.CompiledPlan
}

func NewAuditProtocolStore(
	audit AuditEvidenceStore,
	envelope BootstrapEnvelopeV2,
	controlStores ...ControlStore,
) (*AuditProtocolStore, error) {
	if audit == nil {
		return nil, ErrInvalidStoreRequest
	}
	if len(controlStores) > 1 || len(controlStores) == 1 && controlStores[0] == nil {
		return nil, ErrInvalidStoreRequest
	}
	verified, _, err := VerifyBootstrapEnvelopeV2(envelope)
	if err != nil {
		return nil, invalidBootstrapRecord("audit protocol envelope")
	}
	envelope = verified
	plan, err := bootstrap.ParseCompiledPlan(envelope.Plan)
	if err != nil {
		return nil, invalidBootstrapRecord("audit protocol plan")
	}
	intents := make(map[string]bootstrap.StepIntent, len(plan.Intents()))
	for _, intent := range plan.Intents() {
		if _, duplicate := intents[intent.StepID]; duplicate {
			return nil, invalidBootstrapRecord("audit protocol duplicate intent")
		}
		intents[intent.StepID] = intent
	}
	store := &AuditProtocolStore{audit: audit, evidence: audit, envelope: envelope, intents: intents, plan: plan}
	if len(controlStores) == 1 {
		store.control = controlStores[0]
	}
	return store, nil
}

func (store *AuditProtocolStore) CreateAndVerifyClaim(
	ctx context.Context,
	authorization StoragePhaseAuthorization,
) (VerifiedPhaseClaim, error) {
	if store == nil || store.audit == nil {
		return VerifiedPhaseClaim{}, ErrInvalidStoreRequest
	}
	if err := store.validateAuthorization(ctx, authorization); err != nil {
		return VerifiedPhaseClaim{}, err
	}
	envelope := store.envelope
	record := BootstrapPhaseClaimV1{
		Schema:                BootstrapPhaseClaimSchemaV1,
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
		Phase:                 authorization.Phase,
		StepID:                authorization.StepID,
		Attempt:               authorization.Attempt,
		Authority:             authorization.Authority,
		ApprovalRef:           authorization.ApprovalRef,
		Approval:              authorization.Approval,
		ExecutingIdentity:     authorization.ExecutingIdentity,
		ObservationRevision:   authorization.ObservationRevision,
		ObservedAt:            authorization.ObservedAt,
		ObservationValidUntil: authorization.ObservationValidUntil,
		PermissionEvidence:    cloneClaimPermissionEvidence(authorization.PermissionEvidence),
		Resources:             append([]ExpectedObservationV2(nil), authorization.Resources...),
		ClaimedAt:             authorization.ClaimedAt,
	}
	record, encoded, err := SealBootstrapPhaseClaimV1(record)
	if err != nil {
		return VerifiedPhaseClaim{}, err
	}
	name, err := BootstrapClaimObjectName(envelope.Environment, envelope.OperationID, record.StepID, record.Attempt)
	if err != nil {
		return VerifiedPhaseClaim{}, err
	}
	descriptor, err := store.audit.Create(ctx, name, encoded)
	if err != nil {
		return VerifiedPhaseClaim{}, err
	}
	object, err := store.audit.Read(ctx, name)
	if err != nil || object.Descriptor != descriptor || !descriptor.MatchesContent(encoded) ||
		!bytes.Equal(object.Content, encoded) {
		return VerifiedPhaseClaim{}, invalidBootstrapRecord("claim readback")
	}
	parsed, err := ParseBootstrapPhaseClaimV1(object.Content)
	if err != nil || parsed.RecordSHA256 != record.RecordSHA256 {
		return VerifiedPhaseClaim{}, invalidBootstrapRecord("claim parse readback")
	}
	ref := RecordRefV1{
		Name:         name.String(),
		Descriptor:   ProviderDescriptor(descriptor),
		RecordSHA256: parsed.RecordSHA256,
	}
	return VerifiedPhaseClaim{Record: parsed, Bytes: append([]byte(nil), encoded...), Ref: ref}, nil
}

func (store *AuditProtocolStore) validateAuthorization(
	ctx context.Context,
	authorization StoragePhaseAuthorization,
) error {
	intent, ok := store.intents[authorization.StepID]
	if !ok || authorization.Phase != intent.Kind ||
		authorization.ExecutingIdentity != intent.ExecutingIdentity ||
		authorization.Attempt == 0 || authorization.Attempt > intent.Retry.MaxAttempts ||
		!equalCanonicalValue(authorization.Approval, store.envelope.Approval) {
		return invalidBootstrapRecord("claim sealed intent")
	}
	approvalName, err := BootstrapApprovalObjectName(store.envelope.Environment, store.envelope.OperationID)
	if err != nil || authorization.ApprovalRef != approvalName.String() {
		return invalidBootstrapRecord("claim approval path")
	}
	if authorization.StepID != "k1a-audit-handoff" {
		object, readErr := store.audit.Read(ctx, approvalName)
		approvalJSON, marshalErr := json.Marshal(store.envelope.Approval)
		if readErr != nil || marshalErr != nil ||
			object.Descriptor.Generation == 0 || !object.Descriptor.MatchesContent(approvalJSON) ||
			!bytes.Equal(object.Content, approvalJSON) {
			return invalidBootstrapRecord("claim remote approval")
		}
	}
	if _, err := bootstrap.ClaimEvidenceDeadline(store.plan, authorization.StepID, authorization.PermissionEvidence, authorization.ObservedAt, authorization.ObservationValidUntil, authorization.Approval.ValidUntil, authorization.ClaimedAt); err != nil {
		return invalidBootstrapRecord("claim permission catalogue")
	}
	if err := store.validateAuthority(ctx, authorization); err != nil {
		return err
	}
	if len(authorization.Resources) != len(intent.ResourceIDs) {
		return invalidBootstrapRecord("claim intent resources")
	}
	for index, resourceID := range intent.ResourceIDs {
		var expected *ExpectedObservationV2
		for observationIndex := range store.envelope.ExpectedObservations {
			candidate := &store.envelope.ExpectedObservations[observationIndex]
			if candidate.ResourceID == resourceID {
				if expected != nil {
					return invalidBootstrapRecord("claim duplicate envelope resource")
				}
				expected = candidate
			}
		}
		actual := authorization.Resources[index]
		if expected == nil || actual.ResourceID != resourceID || actual.Kind != expected.Kind ||
			actual.Name != expected.Name || actual.Project != expected.Project ||
			actual.Location != expected.Location || actual.ProviderID != expected.ProviderID ||
			actual.ParentProviderID != expected.ParentProviderID || actual.Permanence != expected.Permanence ||
			actual.DesiredStateFingerprint != expected.DesiredStateFingerprint {
			return invalidBootstrapRecord("claim intent resource binding")
		}
	}
	return nil
}

func (store *AuditProtocolStore) validateAuthority(
	ctx context.Context,
	authorization StoragePhaseAuthorization,
) error {
	authority := authorization.Authority
	if authority.Kind == AuthorityApproval {
		if authorization.StepID != "k1a-audit-handoff" {
			return invalidBootstrapRecord("approval claim authority")
		}
		return nil
	}
	owner, ownerRef, err := store.readAuthorityOwner(ctx, authority)
	if err != nil {
		return err
	}
	heartbeat, heartbeatRef, err := store.readLatestAuthorityHeartbeat(ctx, authority, ownerRef)
	if err != nil {
		return err
	}
	if authorization.ClaimedAt.Before(ownerRef.Descriptor.TimeCreated) ||
		authorization.ClaimedAt.Before(heartbeatRef.Descriptor.TimeCreated) ||
		heartbeat.HolderSessionID != owner.Holder.SessionID {
		return invalidBootstrapRecord("claim owner authority time")
	}
	if authority.Kind == AuthorityBootstrapOwner {
		return nil
	}
	if authority.Kind != AuthorityLockV2 || store.control == nil {
		return invalidBootstrapRecord("claim lock authority store")
	}
	lockName, err := LockObjectName(store.envelope.Environment)
	if err != nil || authority.LockRef != lockName.String() || authority.Lock == nil {
		return invalidBootstrapRecord("claim lock authority path")
	}
	object, err := store.control.Read(ctx, lockName)
	if err != nil || ProviderDescriptor(object.Descriptor) != *authority.Lock ||
		!object.Descriptor.MatchesContent(object.Content) {
		return invalidBootstrapRecord("claim lock authority readback")
	}
	lock, err := ParseLockRecordV2(object.Content)
	if err != nil || lock.RecordSHA256 != authority.LockSHA256 ||
		lock.State != LockStateHeld || lock.Holder == nil ||
		lock.Project != store.envelope.Project || lock.Environment != store.envelope.Environment ||
		lock.WorkflowID != store.envelope.WorkflowID || lock.OperationID != store.envelope.OperationID ||
		lock.PlanID != store.envelope.PlanID || lock.PlanV1Hash != store.envelope.PlanV1Hash ||
		lock.PlanDocumentSHA256 != store.envelope.PlanDocumentSHA256 ||
		lock.ContractHash != store.envelope.ContractHash ||
		lock.EnvelopeSHA256 != store.envelope.EnvelopeSHA256 ||
		lock.EnvelopeBindingSHA256 != store.envelope.EnvelopeBindingSHA256 ||
		lock.AcquisitionID != authority.AcquisitionID ||
		lock.Holder.SessionID != authority.HolderSessionID ||
		lock.Holder.Account != store.envelope.ApprovingHuman ||
		lock.LeaseUntil == nil || !authorization.ClaimedAt.Before(*lock.LeaseUntil) ||
		lock.AuthorizationValidUntil == nil || !authorization.ClaimedAt.Before(*lock.AuthorizationValidUntil) {
		return invalidBootstrapRecord("claim lock authority lineage")
	}
	return nil
}

func (store *AuditProtocolStore) readAuthorityOwner(
	ctx context.Context,
	authority ClaimAuthorityV1,
) (BootstrapOwnerV1, RecordRefV1, error) {
	if authority.OwnerEpoch != 1 || authority.Owner == nil {
		return BootstrapOwnerV1{}, RecordRefV1{}, invalidBootstrapRecord("claim owner authority")
	}
	name, err := BootstrapOwnerObjectName(store.envelope.Environment, store.envelope.OperationID, authority.OwnerEpoch)
	if err != nil || authority.OwnerRef != name.String() {
		return BootstrapOwnerV1{}, RecordRefV1{}, invalidBootstrapRecord("claim owner authority path")
	}
	if err := store.requireEpochOneOwnerSingleton(ctx, name); err != nil {
		return BootstrapOwnerV1{}, RecordRefV1{}, err
	}
	object, err := store.audit.Read(ctx, name)
	if err != nil || ProviderDescriptor(object.Descriptor) != *authority.Owner ||
		!object.Descriptor.MatchesContent(object.Content) {
		return BootstrapOwnerV1{}, RecordRefV1{}, invalidBootstrapRecord("claim owner authority readback")
	}
	owner, err := ParseBootstrapOwnerV1(object.Content)
	approvalName, approvalNameErr := BootstrapApprovalObjectName(store.envelope.Environment, store.envelope.OperationID)
	approvalObject, approvalReadErr := store.audit.Read(ctx, approvalName)
	if err != nil || owner.RecordSHA256 != authority.OwnerSHA256 ||
		approvalNameErr != nil || approvalReadErr != nil ||
		owner.AuthorizationRef.Name != approvalName.String() ||
		owner.AuthorizationRef.Descriptor != ProviderDescriptor(approvalObject.Descriptor) ||
		owner.AuthorizationRef.RecordSHA256 != store.envelope.Approval.RecordSHA256 ||
		owner.StartPhase != string(domain.BootstrapLifecyclePrelockOwner) ||
		owner.Project != store.envelope.Project || owner.Environment != store.envelope.Environment ||
		owner.WorkflowID != store.envelope.WorkflowID || owner.OperationID != store.envelope.OperationID ||
		owner.PlanID != store.envelope.PlanID || owner.PlanV1Hash != store.envelope.PlanV1Hash ||
		owner.PlanDocumentSHA256 != store.envelope.PlanDocumentSHA256 ||
		owner.ContractHash != store.envelope.ContractHash ||
		owner.EnvelopeSHA256 != store.envelope.EnvelopeSHA256 ||
		owner.EnvelopeBindingSHA256 != store.envelope.EnvelopeBindingSHA256 ||
		owner.Epoch != authority.OwnerEpoch || owner.Holder.SessionID != authority.HolderSessionID ||
		owner.Holder.Account != store.envelope.ApprovingHuman {
		return BootstrapOwnerV1{}, RecordRefV1{}, invalidBootstrapRecord("claim owner authority lineage")
	}
	return owner, RecordRefV1{
		Name: name.String(), Descriptor: ProviderDescriptor(object.Descriptor), RecordSHA256: owner.RecordSHA256,
	}, nil
}

func (store *AuditProtocolStore) readLatestAuthorityHeartbeat(
	ctx context.Context,
	authority ClaimAuthorityV1,
	ownerRef RecordRefV1,
) (BootstrapHeartbeatV1, RecordRefV1, error) {
	prefix, err := BootstrapHeartbeatsPrefix(store.envelope.Environment, store.envelope.OperationID, authority.OwnerEpoch)
	if err != nil {
		return BootstrapHeartbeatV1{}, RecordRefV1{}, err
	}
	names, err := store.evidence.List(ctx, prefix)
	if err != nil || len(names) == 0 {
		return BootstrapHeartbeatV1{}, RecordRefV1{}, invalidBootstrapRecord("claim heartbeat history")
	}
	bySequence := make(map[uint64]RecordRefV1, len(names))
	values := make(map[uint64]BootstrapHeartbeatV1, len(names))
	var latestSequence uint64
	var previousProviderTime time.Time
	for _, name := range names {
		object, readErr := store.audit.Read(ctx, name)
		if readErr != nil || !object.Descriptor.MatchesContent(object.Content) {
			return BootstrapHeartbeatV1{}, RecordRefV1{}, invalidBootstrapRecord("claim heartbeat readback")
		}
		heartbeat, parseErr := ParseBootstrapHeartbeatV1(object.Content)
		expectedName, nameErr := BootstrapHeartbeatObjectName(
			store.envelope.Environment,
			store.envelope.OperationID,
			authority.OwnerEpoch,
			heartbeat.Sequence,
		)
		if parseErr != nil || nameErr != nil || name != expectedName ||
			heartbeat.OwnerRef != ownerRef || heartbeat.Epoch != authority.OwnerEpoch ||
			heartbeat.HolderSessionID != authority.HolderSessionID ||
			absDuration(object.Descriptor.TimeCreated.Sub(heartbeat.EmittedAt)) > 60*time.Second {
			return BootstrapHeartbeatV1{}, RecordRefV1{}, invalidBootstrapRecord("claim heartbeat lineage")
		}
		if _, duplicate := values[heartbeat.Sequence]; duplicate {
			return BootstrapHeartbeatV1{}, RecordRefV1{}, invalidBootstrapRecord("claim duplicate heartbeat")
		}
		values[heartbeat.Sequence] = heartbeat
		bySequence[heartbeat.Sequence] = RecordRefV1{
			Name: name.String(), Descriptor: ProviderDescriptor(object.Descriptor), RecordSHA256: heartbeat.RecordSHA256,
		}
		if heartbeat.Sequence > latestSequence {
			latestSequence = heartbeat.Sequence
		}
	}
	if latestSequence != uint64(len(names)) {
		return BootstrapHeartbeatV1{}, RecordRefV1{}, invalidBootstrapRecord("claim heartbeat sequence range")
	}
	for sequence := uint64(1); sequence <= latestSequence; sequence++ {
		heartbeat, exists := values[sequence]
		ref := bySequence[sequence]
		if !exists || sequence == 1 && heartbeat.PreviousHeartbeatRef != nil ||
			sequence > 1 && (heartbeat.PreviousHeartbeatRef == nil || *heartbeat.PreviousHeartbeatRef != bySequence[sequence-1]) ||
			sequence > 1 && !ref.Descriptor.TimeCreated.After(previousProviderTime) {
			return BootstrapHeartbeatV1{}, RecordRefV1{}, invalidBootstrapRecord("claim heartbeat continuity")
		}
		previousProviderTime = ref.Descriptor.TimeCreated
	}
	latest := values[latestSequence]
	latestRef := bySequence[latestSequence]
	if authority.OwnerHeartbeatRef != latestRef.Name || authority.OwnerHeartbeat == nil ||
		*authority.OwnerHeartbeat != latestRef.Descriptor ||
		authority.OwnerHeartbeatSHA256 != latest.RecordSHA256 {
		return BootstrapHeartbeatV1{}, RecordRefV1{}, invalidBootstrapRecord("claim latest heartbeat")
	}
	return latest, latestRef, nil
}

func absDuration(value time.Duration) time.Duration {
	if value < 0 {
		return -value
	}
	return value
}

func (store *AuditProtocolStore) ArmResultWriter(claim VerifiedPhaseClaim) (PhaseResultWriter, error) {
	if store == nil || store.audit == nil || !validRecordRef(claim.Ref) ||
		claim.Ref.RecordSHA256 != claim.Record.RecordSHA256 ||
		!claim.Ref.Descriptor.ObjectDescriptor().MatchesContent(claim.Bytes) {
		return nil, invalidBootstrapRecord("result writer claim")
	}
	parsed, err := ParseBootstrapPhaseClaimV1(claim.Bytes)
	if err != nil || !equalCanonicalValue(parsed, claim.Record) {
		return nil, invalidBootstrapRecord("result writer claim bytes")
	}
	return &boundPhaseResultWriter{audit: store.audit, claim: claim}, nil
}

type boundPhaseResultWriter struct {
	mutex sync.Mutex
	used  bool
	audit AuditStore
	claim VerifiedPhaseClaim
}

func (writer *boundPhaseResultWriter) CreateAndVerifyResult(
	ctx context.Context,
	result BootstrapPhaseResultV1,
) (RecordRefV1, error) {
	if writer == nil || writer.audit == nil {
		return RecordRefV1{}, ErrInvalidStoreRequest
	}
	writer.mutex.Lock()
	defer writer.mutex.Unlock()
	if writer.used {
		return RecordRefV1{}, fmt.Errorf("%w: result writer already consumed", ErrInvalidStoreRequest)
	}
	writer.used = true
	result, encoded, err := SealBootstrapPhaseResultV1(result)
	if err != nil {
		return RecordRefV1{}, err
	}
	if err := ValidateClaimResultBinding(writer.claim.Record, writer.claim.Ref, result); err != nil {
		return RecordRefV1{}, err
	}
	name, err := BootstrapResultObjectName(
		result.Environment,
		result.OperationID,
		result.StepID,
		result.Attempt,
	)
	if err != nil {
		return RecordRefV1{}, err
	}
	descriptor, err := writer.audit.Create(ctx, name, encoded)
	if err != nil {
		return RecordRefV1{}, err
	}
	object, err := writer.audit.Read(ctx, name)
	if err != nil || object.Descriptor != descriptor || !descriptor.MatchesContent(encoded) ||
		!bytes.Equal(object.Content, encoded) {
		return RecordRefV1{}, invalidBootstrapRecord("result readback")
	}
	parsed, err := ParseBootstrapPhaseResultV1(object.Content)
	if err != nil || parsed.RecordSHA256 != result.RecordSHA256 {
		return RecordRefV1{}, invalidBootstrapRecord("result parse readback")
	}
	return RecordRefV1{
		Name:         name.String(),
		Descriptor:   ProviderDescriptor(descriptor),
		RecordSHA256: parsed.RecordSHA256,
	}, nil
}

func (store *AuditProtocolStore) ElectEpochOne(
	ctx context.Context,
	owner BootstrapOwnerV1,
) (RecordRefV1, error) {
	if store == nil || owner.Epoch != 1 || owner.Project != store.envelope.Project ||
		owner.Environment != store.envelope.Environment ||
		owner.WorkflowID != store.envelope.WorkflowID || owner.OperationID != store.envelope.OperationID ||
		owner.PlanID != store.envelope.PlanID || owner.PlanV1Hash != store.envelope.PlanV1Hash ||
		owner.PlanDocumentSHA256 != store.envelope.PlanDocumentSHA256 || owner.ContractHash != store.envelope.ContractHash ||
		owner.EnvelopeSHA256 != store.envelope.EnvelopeSHA256 || owner.EnvelopeBindingSHA256 != store.envelope.EnvelopeBindingSHA256 ||
		owner.Holder.Account != store.envelope.ApprovingHuman {
		return RecordRefV1{}, invalidBootstrapRecord("epoch-one owner binding")
	}
	approvalName, err := BootstrapApprovalObjectName(store.envelope.Environment, store.envelope.OperationID)
	if err != nil || owner.AuthorizationRef.Name != approvalName.String() ||
		owner.AuthorizationRef.RecordSHA256 != store.envelope.Approval.RecordSHA256 {
		return RecordRefV1{}, invalidBootstrapRecord("epoch-one approval binding")
	}
	approvalObject, err := store.audit.Read(ctx, approvalName)
	if err != nil || ProviderDescriptor(approvalObject.Descriptor) != owner.AuthorizationRef.Descriptor {
		return RecordRefV1{}, invalidBootstrapRecord("epoch-one approval readback")
	}
	owner, encoded, err := SealBootstrapOwnerV1(owner)
	if err != nil {
		return RecordRefV1{}, err
	}
	name, err := BootstrapOwnerObjectName(owner.Environment, owner.OperationID, owner.Epoch)
	if err != nil {
		return RecordRefV1{}, err
	}
	ref, err := createAndVerifyOwnerRecord(ctx, store.audit, name, encoded, owner.RecordSHA256, ParseBootstrapOwnerV1)
	if err != nil {
		return RecordRefV1{}, err
	}
	if err := store.requireEpochOneOwnerSingleton(ctx, name); err != nil {
		return RecordRefV1{}, err
	}
	return ref, nil
}

func (store *AuditProtocolStore) requireEpochOneOwnerSingleton(
	ctx context.Context,
	expected AuditObjectName,
) error {
	prefix, err := BootstrapOwnersPrefix(store.envelope.Environment, store.envelope.OperationID)
	if err != nil {
		return err
	}
	names, err := store.evidence.List(ctx, prefix)
	if err != nil || len(names) != 1 || names[0] != expected {
		return invalidBootstrapRecord("epoch-one owner singleton")
	}
	return nil
}

func (store *AuditProtocolStore) AppendHeartbeat(
	ctx context.Context,
	heartbeat BootstrapHeartbeatV1,
) (RecordRefV1, error) {
	if store == nil || heartbeat.Project != store.envelope.Project ||
		heartbeat.Environment != store.envelope.Environment ||
		heartbeat.WorkflowID != store.envelope.WorkflowID || heartbeat.OperationID != store.envelope.OperationID ||
		heartbeat.PlanID != store.envelope.PlanID || heartbeat.EnvelopeSHA256 != store.envelope.EnvelopeSHA256 ||
		heartbeat.EnvelopeBindingSHA256 != store.envelope.EnvelopeBindingSHA256 {
		return RecordRefV1{}, invalidBootstrapRecord("heartbeat binding")
	}
	ownerName, err := BootstrapOwnerObjectName(heartbeat.Environment, heartbeat.OperationID, heartbeat.Epoch)
	if err != nil || heartbeat.OwnerRef.Name != ownerName.String() {
		return RecordRefV1{}, invalidBootstrapRecord("heartbeat owner path")
	}
	ownerObject, err := store.audit.Read(ctx, ownerName)
	if err != nil || ProviderDescriptor(ownerObject.Descriptor) != heartbeat.OwnerRef.Descriptor ||
		!ownerObject.Descriptor.MatchesContent(ownerObject.Content) {
		return RecordRefV1{}, invalidBootstrapRecord("heartbeat owner readback")
	}
	owner, err := ParseBootstrapOwnerV1(ownerObject.Content)
	if err != nil || owner.RecordSHA256 != heartbeat.OwnerRef.RecordSHA256 ||
		owner.Holder.SessionID != heartbeat.HolderSessionID {
		return RecordRefV1{}, invalidBootstrapRecord("heartbeat owner lineage")
	}
	if heartbeat.Sequence > 1 {
		previousName, nameErr := BootstrapHeartbeatObjectName(heartbeat.Environment, heartbeat.OperationID, heartbeat.Epoch, heartbeat.Sequence-1)
		if nameErr != nil || heartbeat.PreviousHeartbeatRef == nil || heartbeat.PreviousHeartbeatRef.Name != previousName.String() {
			return RecordRefV1{}, invalidBootstrapRecord("heartbeat predecessor path")
		}
		previousObject, readErr := store.audit.Read(ctx, previousName)
		if readErr != nil || ProviderDescriptor(previousObject.Descriptor) != heartbeat.PreviousHeartbeatRef.Descriptor {
			return RecordRefV1{}, invalidBootstrapRecord("heartbeat predecessor readback")
		}
		previous, parseErr := ParseBootstrapHeartbeatV1(previousObject.Content)
		if parseErr != nil || previous.RecordSHA256 != heartbeat.PreviousHeartbeatRef.RecordSHA256 {
			return RecordRefV1{}, invalidBootstrapRecord("heartbeat predecessor lineage")
		}
	}
	heartbeat, encoded, err := SealBootstrapHeartbeatV1(heartbeat)
	if err != nil {
		return RecordRefV1{}, err
	}
	name, err := BootstrapHeartbeatObjectName(
		heartbeat.Environment,
		heartbeat.OperationID,
		heartbeat.Epoch,
		heartbeat.Sequence,
	)
	if err != nil {
		return RecordRefV1{}, err
	}
	ref, err := createAndVerifyOwnerRecord(ctx, store.audit, name, encoded, heartbeat.RecordSHA256, ParseBootstrapHeartbeatV1)
	if err != nil {
		return RecordRefV1{}, err
	}
	delta := ref.Descriptor.TimeCreated.Sub(heartbeat.EmittedAt)
	if delta < -60*time.Second || delta > 60*time.Second {
		return RecordRefV1{}, invalidBootstrapRecord("heartbeat provider clock skew")
	}
	return ref, nil
}

type parsedSelfHash interface {
	BootstrapOwnerV1 | BootstrapHeartbeatV1
}

func createAndVerifyOwnerRecord[T parsedSelfHash](
	ctx context.Context,
	audit AuditStore,
	name AuditObjectName,
	encoded []byte,
	hash string,
	parse func([]byte) (T, error),
) (RecordRefV1, error) {
	descriptor, err := audit.Create(ctx, name, encoded)
	if err != nil {
		return RecordRefV1{}, err
	}
	object, err := audit.Read(ctx, name)
	if err != nil || object.Descriptor != descriptor || !descriptor.MatchesContent(encoded) ||
		!bytes.Equal(object.Content, encoded) {
		return RecordRefV1{}, invalidBootstrapRecord("owner evidence readback")
	}
	if _, err := parse(object.Content); err != nil {
		return RecordRefV1{}, err
	}
	return RecordRefV1{
		Name:         name.String(),
		Descriptor:   ProviderDescriptor(descriptor),
		RecordSHA256: hash,
	}, nil
}

var (
	_ PhaseClaimStore     = (*AuditProtocolStore)(nil)
	_ BootstrapOwnerStore = (*AuditProtocolStore)(nil)
	_ PhaseResultWriter   = (*boundPhaseResultWriter)(nil)
)
