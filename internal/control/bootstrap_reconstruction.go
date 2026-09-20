// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/workflow"
)

type BootstrapReconstruction struct {
	Lifecycle     []domain.BootstrapLifecycleState
	Owner         BootstrapOwnerV1
	Adoption      BootstrapLockAdoptedV1
	Claims        []BootstrapPhaseClaimV1
	Results       []BootstrapPhaseResultV1
	FinalLock     BootstrapLockHandleV2
	ReleaseResult RecordRefV1
}

// ReconstructCleanBootstrapV2 verifies the complete remote BL-01 lineage.
// Local state is neither read nor trusted. Continuations are forbidden on the
// clean path, and every singleton/listed sequence must be exact and gap-free.
func ReconstructCleanBootstrapV2(
	ctx context.Context,
	store AuditEvidenceStore,
	controlStore ControlStore,
	envelope BootstrapEnvelopeV2,
) (BootstrapReconstruction, error) {
	return reconstructBootstrapV2(ctx, store, controlStore, envelope, true)
}

// reconstructBootstrapV2 also checks the held, pre-release boundary. Neither
// form proves provider quiescence or authorizes resuming provider work.
func reconstructBootstrapV2(ctx context.Context, store AuditEvidenceStore, controlStore ControlStore,
	envelope BootstrapEnvelopeV2, released bool,
) (BootstrapReconstruction, error) {
	if ctx == nil || store == nil || controlStore == nil {
		return BootstrapReconstruction{}, ErrInvalidStoreRequest
	}
	sealedEnvelope, envelopeJSON, err := VerifyBootstrapEnvelopeV2(envelope)
	if err != nil {
		return BootstrapReconstruction{}, err
	}
	envelope = sealedEnvelope
	if err := verifyAuditObjectBytes(ctx, store, mustEnvelopeName(envelope), envelopeJSON); err != nil {
		return BootstrapReconstruction{}, err
	}
	approvalJSON, err := jsonCanonical(envelope.Approval)
	if err != nil {
		return BootstrapReconstruction{}, err
	}
	approvalName, _ := BootstrapApprovalObjectName(envelope.Environment, envelope.OperationID)
	approvalObject, err := store.Read(ctx, approvalName)
	if err != nil || !approvalObject.Descriptor.MatchesContent(approvalJSON) || !bytes.Equal(approvalObject.Content, approvalJSON) {
		return BootstrapReconstruction{}, invalidBootstrapRecord("clean reconstruction approval readback")
	}
	approvalRef := RecordRefV1{Name: approvalName.String(), Descriptor: ProviderDescriptor(approvalObject.Descriptor), RecordSHA256: envelope.Approval.RecordSHA256}
	planName, _ := PlanObjectName(envelope.Environment, envelope.PlanID)
	if err := verifyAuditObjectBytes(ctx, store, planName, envelope.Plan); err != nil {
		return BootstrapReconstruction{}, err
	}
	continuationsPrefix, _ := BootstrapContinuationsPrefix(envelope.Environment, envelope.OperationID)
	continuations, err := store.List(ctx, continuationsPrefix)
	if err != nil || len(continuations) != 0 {
		return BootstrapReconstruction{}, invalidBootstrapRecord("clean reconstruction continuation")
	}

	if err := requireNoBootstrapCleanup(ctx, store, envelope); err != nil {
		return BootstrapReconstruction{}, err
	}

	ownersPrefix, _ := BootstrapOwnersPrefix(envelope.Environment, envelope.OperationID)
	owners, err := store.List(ctx, ownersPrefix)
	ownerName, _ := BootstrapOwnerObjectName(envelope.Environment, envelope.OperationID, 1)
	if err != nil || len(owners) != 1 || owners[0] != ownerName {
		return BootstrapReconstruction{}, invalidBootstrapRecord("clean reconstruction owner")
	}
	ownerObject, err := store.Read(ctx, ownerName)
	if err != nil || !ownerObject.Descriptor.MatchesContent(ownerObject.Content) {
		return BootstrapReconstruction{}, invalidBootstrapRecord("clean reconstruction owner read")
	}
	owner, err := ParseBootstrapOwnerV1(ownerObject.Content)
	if err != nil || owner.Project != envelope.Project || owner.Environment != envelope.Environment ||
		owner.WorkflowID != envelope.WorkflowID || owner.OperationID != envelope.OperationID || owner.PlanID != envelope.PlanID ||
		owner.PlanV1Hash != envelope.PlanV1Hash || owner.PlanDocumentSHA256 != envelope.PlanDocumentSHA256 ||
		owner.ContractHash != envelope.ContractHash || owner.EnvelopeBindingSHA256 != envelope.EnvelopeBindingSHA256 ||
		owner.Epoch != 1 || owner.AuthorizationRef != approvalRef ||
		ownerObject.Descriptor.TimeCreated.Before(approvalRef.Descriptor.TimeCreated) ||
		owner.EnvelopeSHA256 != sealedEnvelope.EnvelopeSHA256 || owner.Holder.Account != envelope.ApprovingHuman {
		return BootstrapReconstruction{}, invalidBootstrapRecord("clean reconstruction owner lineage")
	}
	ownerRef := RecordRefV1{
		Name: ownerName.String(), Descriptor: ProviderDescriptor(ownerObject.Descriptor), RecordSHA256: owner.RecordSHA256,
	}

	heartbeatsPrefix, _ := BootstrapHeartbeatsPrefix(envelope.Environment, envelope.OperationID, 1)
	heartbeatNames, err := store.List(ctx, heartbeatsPrefix)
	if err != nil || len(heartbeatNames) == 0 {
		return BootstrapReconstruction{}, invalidBootstrapRecord("clean reconstruction heartbeats")
	}
	slices.SortFunc(heartbeatNames, func(left, right AuditObjectName) int { return bytes.Compare([]byte(left.value), []byte(right.value)) })
	var previousHeartbeatRef *RecordRefV1
	var previousHeartbeatTime time.Time
	heartbeatRefs := make(map[string]RecordRefV1, len(heartbeatNames))
	for index, name := range heartbeatNames {
		sequence := uint64(index + 1)
		expectedName, _ := BootstrapHeartbeatObjectName(envelope.Environment, envelope.OperationID, 1, sequence)
		if name != expectedName {
			return BootstrapReconstruction{}, invalidBootstrapRecord("clean reconstruction heartbeat gap")
		}
		object, readErr := store.Read(ctx, name)
		heartbeat, parseErr := ParseBootstrapHeartbeatV1(object.Content)
		if readErr != nil || parseErr != nil || !object.Descriptor.MatchesContent(object.Content) ||
			heartbeat.Project != envelope.Project || heartbeat.Environment != envelope.Environment ||
			heartbeat.WorkflowID != envelope.WorkflowID || heartbeat.OperationID != envelope.OperationID ||
			heartbeat.PlanID != envelope.PlanID || heartbeat.EnvelopeSHA256 != envelope.EnvelopeSHA256 ||
			heartbeat.EnvelopeBindingSHA256 != envelope.EnvelopeBindingSHA256 || heartbeat.Epoch != 1 ||
			object.Descriptor.TimeCreated.Before(ownerRef.Descriptor.TimeCreated) ||
			heartbeat.Sequence != sequence || heartbeat.OwnerRef != ownerRef ||
			heartbeat.HolderSessionID != owner.Holder.SessionID ||
			absDuration(object.Descriptor.TimeCreated.Sub(heartbeat.EmittedAt)) > 60*time.Second ||
			(index > 0 && !object.Descriptor.TimeCreated.After(previousHeartbeatTime)) ||
			(sequence == 1 && heartbeat.PreviousHeartbeatRef != nil) ||
			(sequence > 1 && (heartbeat.PreviousHeartbeatRef == nil || previousHeartbeatRef == nil ||
				!equalCanonicalValue(*heartbeat.PreviousHeartbeatRef, *previousHeartbeatRef))) {
			return BootstrapReconstruction{}, invalidBootstrapRecord("clean reconstruction heartbeat lineage")
		}
		ref := RecordRefV1{Name: name.String(), Descriptor: ProviderDescriptor(object.Descriptor), RecordSHA256: heartbeat.RecordSHA256}
		previousHeartbeatRef = &ref
		previousHeartbeatTime = object.Descriptor.TimeCreated
		heartbeatRefs[ref.Name] = ref
	}

	adoptionName, _ := BootstrapLockAdoptedObjectName(envelope.Environment, envelope.OperationID)
	adoptionObject, err := store.Read(ctx, adoptionName)
	adoption, parseErr := ParseBootstrapLockAdoptedV1(adoptionObject.Content)
	lockName, _ := LockObjectName(envelope.Environment)
	if err != nil || parseErr != nil || !adoptionObject.Descriptor.MatchesContent(adoptionObject.Content) ||
		adoption.Project != envelope.Project || adoption.Environment != envelope.Environment ||
		adoption.WorkflowID != envelope.WorkflowID || adoption.OperationID != envelope.OperationID ||
		adoption.PlanID != envelope.PlanID || adoption.PlanV1Hash != envelope.PlanV1Hash ||
		adoption.PlanDocumentSHA256 != envelope.PlanDocumentSHA256 || adoption.ContractHash != envelope.ContractHash ||
		adoption.EnvelopeBindingSHA256 != envelope.EnvelopeBindingSHA256 ||
		adoption.LockRef != lockName.String() || adoption.PendingHarnessRef.Name != HarnessStateObjectName().String() ||
		adoption.FirstLockHeartbeat.Generation <= adoption.Lock.Generation ||
		adoption.OwnerRef != ownerName.String() || adoption.OwnerSHA256 != owner.RecordSHA256 ||
		adoption.OwnerEpoch != owner.Epoch || adoption.HolderSessionID != owner.Holder.SessionID ||
		adoption.EnvelopeSHA256 != envelope.EnvelopeSHA256 ||
		adoption.AdoptedAt.Before(ownerObject.Descriptor.TimeCreated) {
		return BootstrapReconstruction{}, invalidBootstrapRecord("clean reconstruction adoption")
	}

	plan, err := bootstrap.ParseCompiledPlan(envelope.Plan)
	if err != nil {
		return BootstrapReconstruction{}, err
	}
	expectedIntents := make([]bootstrap.StepIntent, 0, len(plan.Intents())-1)
	for _, intent := range plan.Intents() {
		if intent.Kind != bootstrap.IntentBootstrapOwner && (released || intent.StepID != "terminal-lock-release") {
			expectedIntents = append(expectedIntents, intent)
		}
	}
	claimsPrefix, _ := BootstrapClaimsPrefix(envelope.Environment, envelope.OperationID)
	claimNames, err := store.List(ctx, claimsPrefix)
	if err != nil || len(claimNames) != len(expectedIntents) {
		return BootstrapReconstruction{}, invalidBootstrapRecord("clean reconstruction claim count")
	}
	resultsPrefix, _ := BootstrapResultsPrefix(envelope.Environment, envelope.OperationID)
	resultNames, err := store.List(ctx, resultsPrefix)
	if err != nil || len(resultNames) != len(expectedIntents) {
		return BootstrapReconstruction{}, invalidBootstrapRecord("clean reconstruction result count")
	}
	claimSet := auditNameSet(claimNames)
	resultSet := auditNameSet(resultNames)
	reconstruction := BootstrapReconstruction{Owner: owner}
	var previousResultAt time.Time
	for _, intent := range expectedIntents {
		claimName, _ := BootstrapClaimObjectName(envelope.Environment, envelope.OperationID, intent.StepID, 1)
		resultName, _ := BootstrapResultObjectName(envelope.Environment, envelope.OperationID, intent.StepID, 1)
		if !claimSet[claimName.String()] || !resultSet[resultName.String()] {
			return BootstrapReconstruction{}, invalidBootstrapRecord("clean reconstruction step evidence")
		}
		claimObject, readErr := store.Read(ctx, claimName)
		claim, parseErr := ParseBootstrapPhaseClaimV1(claimObject.Content)
		if readErr != nil || parseErr != nil || !claimObject.Descriptor.MatchesContent(claimObject.Content) ||
			!reconstructedClaimMatchesEnvelope(claim, envelope, intent) || claim.ClaimedAt.Before(previousResultAt) ||
			claim.Phase != intent.Kind ||
			claim.StepID != intent.StepID || claim.Attempt != 1 || len(claim.Resources) != len(intent.ResourceIDs) {
			return BootstrapReconstruction{}, invalidBootstrapRecord("clean reconstruction claim")
		}
		if _, err := bootstrap.ClaimEvidenceDeadline(plan, claim.StepID, claim.PermissionEvidence, claim.ObservedAt, claim.ObservationValidUntil, claim.Approval.ValidUntil, claim.ClaimedAt); err != nil {
			return BootstrapReconstruction{}, invalidBootstrapRecord("clean reconstruction permission admission")
		}
		if err := validateReconstructedClaimAuthority(claim, ownerRef, heartbeatRefs, adoption); err != nil {
			return BootstrapReconstruction{}, err
		}
		resultObject, readErr := store.Read(ctx, resultName)
		result, parseErr := ParseBootstrapPhaseResultV1(resultObject.Content)
		claimRef := RecordRefV1{Name: claimName.String(), Descriptor: ProviderDescriptor(claimObject.Descriptor), RecordSHA256: claim.RecordSHA256}
		if readErr != nil || parseErr != nil || !resultObject.Descriptor.MatchesContent(resultObject.Content) ||
			ValidateClaimResultBinding(claim, claimRef, result) != nil ||
			(result.Outcome != ResultCreated && result.Outcome != ResultDesired) {
			return BootstrapReconstruction{}, invalidBootstrapRecord("clean reconstruction result")
		}
		if !reconstructedAdoptionResultMatches(result, adoption, ProviderDescriptor(adoptionObject.Descriptor)) {
			return BootstrapReconstruction{}, invalidBootstrapRecord("clean reconstruction adoption result")
		}
		reconstruction.Claims = append(reconstruction.Claims, claim)
		reconstruction.Results = append(reconstruction.Results, result)
		previousResultAt = result.RecordedAt
		if intent.StepID == "terminal-lock-release" {
			reconstruction.ReleaseResult = RecordRefV1{Name: resultName.String(), Descriptor: ProviderDescriptor(resultObject.Descriptor), RecordSHA256: result.RecordSHA256}
		}
	}

	stepsPrefix, _ := BootstrapStepsPrefix(envelope.Environment, envelope.OperationID)
	stepNames, err := store.List(ctx, stepsPrefix)
	wantLifecycleCount := 8
	if released {
		wantLifecycleCount = 9
	}
	if err != nil || len(stepNames) != wantLifecycleCount {
		return BootstrapReconstruction{}, invalidBootstrapRecord("clean reconstruction lifecycle count")
	}
	slices.SortFunc(stepNames, func(left, right AuditObjectName) int { return bytes.Compare([]byte(left.value), []byte(right.value)) })
	var previous domain.BootstrapLifecycleState
	var previousRecordedAt time.Time
	for index, name := range stepNames {
		object, readErr := store.Read(ctx, name)
		entry, parseErr := workflow.DecodeJournalEntry(object.Content)
		expectedName, nameErr := JournalEntryObjectName(envelope.Environment, entry)
		if readErr != nil || parseErr != nil || !object.Descriptor.MatchesContent(object.Content) ||
			nameErr != nil || name != expectedName ||
			entry.Sequence != uint64(index+1) ||
			entry.OperationID != envelope.OperationID || entry.PlanID != envelope.PlanID ||
			entry.ContractHash != envelope.ContractHash || entry.BootstrapLifecycle == nil ||
			(index > 0 && entry.RecordedAt.Before(previousRecordedAt)) {
			return BootstrapReconstruction{}, invalidBootstrapRecord("clean reconstruction lifecycle entry")
		}
		if index == 0 {
			if *entry.BootstrapLifecycle != domain.BootstrapLifecycleLocalSealed || !bytes.Equal(object.Content, envelope.FirstJournalEntry) {
				return BootstrapReconstruction{}, invalidBootstrapRecord("clean reconstruction S0")
			}
		} else if !previous.Next(*entry.BootstrapLifecycle) {
			return BootstrapReconstruction{}, invalidBootstrapRecord("clean reconstruction lifecycle gap")
		}
		previous = *entry.BootstrapLifecycle
		previousRecordedAt = entry.RecordedAt
		reconstruction.Lifecycle = append(reconstruction.Lifecycle, previous)
	}

	lockObject, err := controlStore.Read(ctx, lockName)
	lockRecord, parseErr := ParseLockRecordV2(lockObject.Content)
	if err != nil || parseErr != nil || !lockObject.Descriptor.MatchesContent(lockObject.Content) ||
		lockRecord.Project != envelope.Project || lockRecord.Environment != envelope.Environment {
		return BootstrapReconstruction{}, invalidBootstrapRecord("clean reconstruction released lock")
	}
	reconstruction.Adoption = adoption
	reconstruction.FinalLock = BootstrapLockHandleV2{Record: lockRecord, Bytes: append([]byte(nil), lockObject.Content...), SHA256: lockRecord.RecordSHA256, Descriptor: ProviderDescriptor(lockObject.Descriptor)}
	if !released {
		if lockRecord.State != LockStateHeld || lockRecord.Holder == nil || *lockRecord.Holder != owner.Holder ||
			lockRecord.AcquisitionID != adoption.AcquisitionID || lockRecord.WorkflowID != envelope.WorkflowID ||
			lockRecord.OperationID != envelope.OperationID || lockRecord.PlanID != envelope.PlanID ||
			lockRecord.PlanV1Hash != envelope.PlanV1Hash || lockRecord.PlanDocumentSHA256 != envelope.PlanDocumentSHA256 ||
			lockRecord.ContractHash != envelope.ContractHash || lockRecord.EnvelopeSHA256 != envelope.EnvelopeSHA256 ||
			lockRecord.EnvelopeBindingSHA256 != envelope.EnvelopeBindingSHA256 ||
			uint64(lockObject.Descriptor.Generation) < adoption.FirstLockHeartbeat.Generation {
			return BootstrapReconstruction{}, invalidBootstrapRecord("clean reconstruction held lock")
		}
		return reconstruction, nil
	}
	if lockRecord.State != LockStateReleased {
		return BootstrapReconstruction{}, invalidBootstrapRecord("clean reconstruction lock not released")
	}
	releaseDescriptorHash, err := hashCanonicalJSON(ProviderDescriptor(lockObject.Descriptor))
	if err != nil {
		return BootstrapReconstruction{}, err
	}
	terminalResult := reconstruction.Results[len(reconstruction.Results)-1]
	terminalClaim := reconstruction.Claims[len(reconstruction.Claims)-1]
	if terminalResult.StepID != "terminal-lock-release" || len(terminalResult.Resources) != 1 ||
		terminalClaim.Authority.Lock == nil || uint64(lockObject.Descriptor.Generation) <= terminalClaim.Authority.Lock.Generation ||
		terminalResult.Resources[0].ProviderDescriptorSHA256 != releaseDescriptorHash {
		return BootstrapReconstruction{}, invalidBootstrapRecord("clean reconstruction release evidence")
	}
	return reconstruction, nil
}

func reconstructedAdoptionResultMatches(result BootstrapPhaseResultV1, adoption BootstrapLockAdoptedV1, descriptor ProviderObjectDescriptorV1) bool {
	var expected map[string]ProviderObjectDescriptorV1
	switch result.StepID {
	case "k2l-bootstrap-lock":
		expected = map[string]ProviderObjectDescriptorV1{"environment-lock": adoption.Lock}
	case "k2h-lock-adoption":
		expected = map[string]ProviderObjectDescriptorV1{
			"environment-lock": adoption.FirstLockHeartbeat,
			"pending-harness":  adoption.PendingHarnessRef.Descriptor,
			"control-adoption": descriptor,
		}
	default:
		return true
	}
	if len(result.Resources) != len(expected) {
		return false
	}
	for _, resource := range result.Resources {
		want, exists := expected[resource.ResourceID]
		hash, err := hashCanonicalJSON(want)
		if !exists || err != nil || resource.ProviderDescriptorSHA256 != hash {
			return false
		}
	}
	return true
}

func reconstructedClaimMatchesEnvelope(claim BootstrapPhaseClaimV1, envelope BootstrapEnvelopeV2, intent bootstrap.StepIntent) bool {
	approvalName, _ := BootstrapApprovalObjectName(envelope.Environment, envelope.OperationID)
	if claim.Project != envelope.Project || claim.Environment != envelope.Environment ||
		claim.WorkflowID != envelope.WorkflowID || claim.OperationID != envelope.OperationID || claim.PlanID != envelope.PlanID ||
		claim.PlanV1Hash != envelope.PlanV1Hash || claim.PlanDocumentSHA256 != envelope.PlanDocumentSHA256 ||
		claim.ContractHash != envelope.ContractHash || claim.EnvelopeSHA256 != envelope.EnvelopeSHA256 ||
		claim.EnvelopeBindingSHA256 != envelope.EnvelopeBindingSHA256 ||
		claim.ApprovalRef != approvalName.String() || claim.Approval != envelope.Approval ||
		claim.ExecutingIdentity != intent.ExecutingIdentity || len(claim.Resources) != len(intent.ResourceIDs) {
		return false
	}
	for index, resourceID := range intent.ResourceIDs {
		found := false
		for _, expected := range envelope.ExpectedObservations {
			if expected.ResourceID != resourceID {
				continue
			}
			actual := claim.Resources[index]
			// Fresh observations may change; the approved identity and desired
			// state may not. Compare every remaining field, including order.
			actual.ObservationClass = expected.ObservationClass
			actual.ObservationFingerprint = expected.ObservationFingerprint
			if actual != expected {
				return false
			}
			found = true
		}
		if !found {
			return false
		}
	}
	return true
}

func validateReconstructedClaimAuthority(
	claim BootstrapPhaseClaimV1,
	ownerRef RecordRefV1,
	heartbeats map[string]RecordRefV1,
	adoption BootstrapLockAdoptedV1,
) error {
	if claim.Authority.Kind == AuthorityApproval {
		if claim.StepID != "k1a-audit-handoff" {
			return invalidBootstrapRecord("clean reconstruction approval authority")
		}
		return nil
	}
	authority := claim.Authority
	if authority.OwnerRef != ownerRef.Name || authority.Owner == nil ||
		*authority.Owner != ownerRef.Descriptor || authority.OwnerSHA256 != ownerRef.RecordSHA256 ||
		authority.OwnerEpoch != adoption.OwnerEpoch || authority.HolderSessionID != adoption.HolderSessionID {
		return invalidBootstrapRecord("clean reconstruction owner authority")
	}
	heartbeatRef, exists := heartbeats[authority.OwnerHeartbeatRef]
	if !exists || authority.OwnerHeartbeat == nil || *authority.OwnerHeartbeat != heartbeatRef.Descriptor ||
		authority.OwnerHeartbeatSHA256 != heartbeatRef.RecordSHA256 ||
		claim.ClaimedAt.Before(heartbeatRef.Descriptor.TimeCreated) {
		return invalidBootstrapRecord("clean reconstruction heartbeat authority")
	}
	if authority.Kind == AuthorityLockV2 && (authority.AcquisitionID != adoption.AcquisitionID ||
		authority.LockRef != adoption.LockRef || authority.Lock == nil || authority.Lock.Generation < adoption.FirstLockHeartbeat.Generation) {
		return invalidBootstrapRecord("clean reconstruction lock authority")
	}
	return nil
}

func verifyAuditObjectBytes(ctx context.Context, store AuditStore, name AuditObjectName, expected []byte) error {
	object, err := store.Read(ctx, name)
	if err != nil || !object.Descriptor.MatchesContent(expected) || !bytes.Equal(object.Content, expected) {
		return invalidBootstrapRecord("reconstruction package object")
	}
	return nil
}

func mustEnvelopeName(envelope BootstrapEnvelopeV2) AuditObjectName {
	name, _ := BootstrapEnvelopeObjectName(envelope.Environment, envelope.OperationID)
	return name
}

func auditNameSet(names []AuditObjectName) map[string]bool {
	result := make(map[string]bool, len(names))
	for _, name := range names {
		if result[name.String()] {
			return map[string]bool{}
		}
		result[name.String()] = true
	}
	return result
}

func jsonCanonical(value any) ([]byte, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("%w: reconstruction JSON", ErrInvalidBootstrapRecord)
	}
	return encoded, nil
}
