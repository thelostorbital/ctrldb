// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/workflow"
)

// NewBootstrapApprovalProofV2 seals AP-3 evidence for one immutable compiled
// plan and operation. It carries no credential or signature material.
func NewBootstrapApprovalProofV2(
	plan bootstrap.CompiledPlan,
	operationID, approvedBy string,
	approvedAt, validUntil time.Time,
) (BootstrapApprovalProofV2, error) {
	sealed := plan.Plan()
	value := BootstrapApprovalProofV2{
		Schema:                BootstrapApprovalSchemaV2,
		Project:               sealed.ProjectID,
		Environment:           sealed.Environment,
		WorkflowID:            sealed.WorkflowID,
		OperationID:           operationID,
		PlanID:                sealed.PlanID,
		PlanV1Hash:            sealed.PlanHash,
		PlanDocumentSHA256:    plan.DocumentHash(),
		ContractHash:          plan.ExecutionContract().Digest(),
		EnvelopeBindingSHA256: plan.Binding().BindingSHA256,
		ApprovalClass:         sealed.ApprovalClass,
		ApprovedBy:            approvedBy,
		ApprovedAt:            approvedAt,
		ValidUntil:            validUntil,
	}
	if approvedAt.Before(sealed.CreatedAt) || validUntil.After(sealed.ExpiresAt) ||
		approvedBy != sealed.Principal {
		return BootstrapApprovalProofV2{}, invalidBootstrapRecord("approval plan binding")
	}
	sealedValue, _, err := SealBootstrapApprovalProofV2(value)
	return sealedValue, err
}

// NewBootstrapEnvelopeV2 seals the local S0 package. The absence
// fingerprints bind each desired resource to the exact preflight revision and
// window already sealed by the compiled plan.
func NewBootstrapEnvelopeV2(
	plan bootstrap.CompiledPlan,
	operationID string,
	approval BootstrapApprovalProofV2,
	firstJournal domain.JournalEntry,
	sealedAt time.Time,
) (BootstrapEnvelopeV2, error) {
	planJSON, err := plan.CanonicalJSON()
	if err != nil {
		return BootstrapEnvelopeV2{}, invalidBootstrapRecord("compiled plan")
	}
	journalJSON, err := workflow.EncodeJournalEntry(firstJournal)
	if err != nil {
		return BootstrapEnvelopeV2{}, invalidBootstrapRecord("first journal")
	}
	sealed := plan.Plan()
	desired := plan.DesiredState()
	journalName, err := JournalEntryObjectName(sealed.Environment, firstJournal)
	if err != nil {
		return BootstrapEnvelopeV2{}, err
	}
	observations := make([]ExpectedObservationV2, 0, len(plan.DesiredResources()))
	for _, resource := range plan.DesiredResources() {
		fingerprint, err := hashCanonicalJSON(struct {
			Schema        string    `json:"schema"`
			Revision      string    `json:"revision"`
			ObservedAt    time.Time `json:"observedAt"`
			ValidUntil    time.Time `json:"validUntil"`
			ResourceID    string    `json:"resourceId"`
			ProviderID    string    `json:"providerId"`
			ObservedClass string    `json:"observedClass"`
		}{
			Schema:        "ctrldb.ctrlboard.dev/bootstrap-observation/v1",
			Revision:      plan.Binding().ObservationRevision,
			ObservedAt:    plan.Binding().ObservedAt,
			ValidUntil:    plan.Binding().ValidUntil,
			ResourceID:    resource.ID,
			ProviderID:    resource.ProviderID,
			ObservedClass: ObservationAbsent,
		})
		if err != nil {
			return BootstrapEnvelopeV2{}, err
		}
		observations = append(observations, ExpectedObservationV2{
			ResourceID:              resource.ID,
			Kind:                    resource.Kind,
			Name:                    resource.Name,
			Project:                 resource.Project,
			Location:                resource.Location,
			ProviderID:              resource.ProviderID,
			ParentProviderID:        resource.ParentProviderID,
			Permanence:              resource.Permanence,
			DesiredStateFingerprint: resource.DesiredStateFingerprint,
			ObservationClass:        ObservationAbsent,
			ObservationFingerprint:  fingerprint,
		})
	}
	value := BootstrapEnvelopeV2{
		Schema:                 BootstrapEnvelopeSchemaV2,
		Project:                sealed.ProjectID,
		Environment:            sealed.Environment,
		WorkflowID:             sealed.WorkflowID,
		OperationID:            operationID,
		PlanID:                 sealed.PlanID,
		PlanV1Hash:             sealed.PlanHash,
		PlanDocumentSHA256:     plan.DocumentHash(),
		ContractHash:           plan.ExecutionContract().Digest(),
		EnvelopeBindingSHA256:  plan.Binding().BindingSHA256,
		ApprovingHuman:         sealed.Principal,
		AuditBucket:            desired.AuditBucket,
		AuditBucketLocation:    desired.Region,
		ControlBucket:          desired.ControlBucket,
		Plan:                   planJSON,
		Approval:               approval,
		ExpectedObservations:   observations,
		FirstJournalObjectName: journalName.String(),
		FirstJournalEntry:      journalJSON,
		SealedAt:               sealedAt,
	}
	sealedValue, _, err := SealBootstrapEnvelopeV2(value)
	return sealedValue, err
}

func (value *BootstrapApprovalProofV2) maximumBytes() int   { return MaxBootstrapApprovalV2Bytes }
func (value *BootstrapApprovalProofV2) hashValue() string   { return value.RecordSHA256 }
func (value *BootstrapApprovalProofV2) setHash(hash string) { value.RecordSHA256 = hash }
func (value *BootstrapApprovalProofV2) validateCore() error {
	if value.Schema != BootstrapApprovalSchemaV2 ||
		!validProtocolIdentity(value.Project, value.Environment, value.OperationID, value.PlanID) ||
		value.WorkflowID != bootstrap.WorkflowID ||
		!validLineageHashes(value.PlanV1Hash, value.PlanDocumentSHA256, value.ContractHash, value.EnvelopeBindingSHA256) ||
		value.ApprovalClass != domain.ApprovalSecuritySensitive ||
		!validPrincipal(value.ApprovedBy) ||
		!validUTC(value.ApprovedAt) || !validUTC(value.ValidUntil) ||
		!value.ApprovedAt.Before(value.ValidUntil) {
		return invalidBootstrapRecord("approval")
	}
	return nil
}

func (value *BootstrapEnvelopeV2) maximumBytes() int   { return MaxBootstrapEnvelopeV2Bytes }
func (value *BootstrapEnvelopeV2) hashValue() string   { return value.EnvelopeSHA256 }
func (value *BootstrapEnvelopeV2) setHash(hash string) { value.EnvelopeSHA256 = hash }
func (value *BootstrapEnvelopeV2) validateCore() error {
	if value.Schema != BootstrapEnvelopeSchemaV2 ||
		!validProtocolIdentity(value.Project, value.Environment, value.OperationID, value.PlanID) ||
		value.WorkflowID != bootstrap.WorkflowID ||
		!validLineageHashes(value.PlanV1Hash, value.PlanDocumentSHA256, value.ContractHash, value.EnvelopeBindingSHA256) ||
		!validPrincipal(value.ApprovingHuman) ||
		value.AuditBucket == "" || value.ControlBucket == "" || value.AuditBucket == value.ControlBucket ||
		value.AuditBucketLocation == "" || len(value.Plan) == 0 || len(value.FirstJournalEntry) == 0 ||
		value.FirstJournalObjectName == "" || !validUTC(value.SealedAt) ||
		len(value.ExpectedObservations) == 0 ||
		value.Approval.RecordSHA256 == "" {
		return invalidBootstrapRecord("envelope")
	}
	plan, err := bootstrap.ParseCompiledPlan(value.Plan)
	if err != nil {
		return invalidBootstrapRecord("embedded plan")
	}
	sealed := plan.Plan()
	desired := plan.DesiredState()
	if value.Project != sealed.ProjectID || value.Environment != sealed.Environment ||
		value.PlanID != sealed.PlanID || value.PlanV1Hash != sealed.PlanHash ||
		value.PlanDocumentSHA256 != plan.DocumentHash() ||
		value.ContractHash != plan.ExecutionContract().Digest() ||
		value.EnvelopeBindingSHA256 != plan.Binding().BindingSHA256 ||
		value.ApprovingHuman != sealed.Principal ||
		value.AuditBucket != desired.AuditBucket ||
		value.AuditBucketLocation != desired.Region ||
		value.ControlBucket != desired.ControlBucket ||
		value.SealedAt.Before(sealed.CreatedAt) ||
		!value.SealedAt.Before(earliestTime(
			sealed.ExpiresAt,
			plan.Binding().ValidUntil,
			plan.PermissionEvidence().ValidUntil,
			value.Approval.ValidUntil,
		)) {
		return invalidBootstrapRecord("envelope plan binding")
	}
	if err := validateEmbeddedApproval(value.Approval); err != nil ||
		value.Approval.Project != value.Project ||
		value.Approval.Environment != value.Environment ||
		value.Approval.OperationID != value.OperationID ||
		value.Approval.PlanID != value.PlanID ||
		value.Approval.PlanV1Hash != value.PlanV1Hash ||
		value.Approval.PlanDocumentSHA256 != value.PlanDocumentSHA256 ||
		value.Approval.ContractHash != value.ContractHash ||
		value.Approval.EnvelopeBindingSHA256 != value.EnvelopeBindingSHA256 ||
		value.Approval.ApprovedBy != value.ApprovingHuman ||
		value.SealedAt.Before(value.Approval.ApprovedAt) ||
		!value.SealedAt.Before(value.Approval.ValidUntil) {
		return invalidBootstrapRecord("envelope approval binding")
	}
	entry, err := workflow.DecodeJournalEntry(value.FirstJournalEntry)
	if err != nil || entry.OperationID != value.OperationID || entry.PlanID != value.PlanID ||
		entry.ContractHash != value.ContractHash || entry.Sequence != 1 ||
		entry.Kind != domain.JournalEntryTransition || entry.OperationState != domain.OperationDiscover ||
		entry.BootstrapLifecycle == nil ||
		*entry.BootstrapLifecycle != domain.BootstrapLifecycleLocalSealed ||
		entry.RecordedAt.After(value.SealedAt) {
		return invalidBootstrapRecord("embedded first journal")
	}
	journalName, err := JournalEntryObjectName(value.Environment, entry)
	if err != nil || journalName.String() != value.FirstJournalObjectName {
		return invalidBootstrapRecord("first journal path")
	}
	resources := plan.DesiredResources()
	if len(value.ExpectedObservations) != len(resources) {
		return invalidBootstrapRecord("expected observations")
	}
	for index, observed := range value.ExpectedObservations {
		resource := resources[index]
		if observed.ResourceID != resource.ID || observed.Kind != resource.Kind ||
			observed.Name != resource.Name || observed.Project != resource.Project ||
			observed.Location != resource.Location || observed.ProviderID != resource.ProviderID ||
			observed.ParentProviderID != resource.ParentProviderID ||
			observed.Permanence != resource.Permanence ||
			observed.DesiredStateFingerprint != resource.DesiredStateFingerprint ||
			observed.ObservationClass != ObservationAbsent {
			return invalidBootstrapRecord("expected observation binding")
		}
		fingerprint, err := hashCanonicalJSON(struct {
			Schema        string    `json:"schema"`
			Revision      string    `json:"revision"`
			ObservedAt    time.Time `json:"observedAt"`
			ValidUntil    time.Time `json:"validUntil"`
			ResourceID    string    `json:"resourceId"`
			ProviderID    string    `json:"providerId"`
			ObservedClass string    `json:"observedClass"`
		}{
			Schema:   "ctrldb.ctrlboard.dev/bootstrap-observation/v1",
			Revision: plan.Binding().ObservationRevision, ObservedAt: plan.Binding().ObservedAt,
			ValidUntil: plan.Binding().ValidUntil, ResourceID: resource.ID,
			ProviderID: resource.ProviderID, ObservedClass: ObservationAbsent,
		})
		if err != nil || observed.ObservationFingerprint != fingerprint {
			return invalidBootstrapRecord("expected observation fingerprint")
		}
	}
	return nil
}

func (value *BootstrapOwnerV1) maximumBytes() int   { return MaxBootstrapOwnerV1Bytes }
func (value *BootstrapOwnerV1) hashValue() string   { return value.RecordSHA256 }
func (value *BootstrapOwnerV1) setHash(hash string) { value.RecordSHA256 = hash }
func (value *BootstrapOwnerV1) validateCore() error {
	if value.Schema != BootstrapOwnerSchemaV1 ||
		!validProtocolIdentity(value.Project, value.Environment, value.OperationID, value.PlanID) ||
		value.WorkflowID != bootstrap.WorkflowID ||
		!validLineageHashes(value.PlanV1Hash, value.PlanDocumentSHA256, value.ContractHash, value.EnvelopeSHA256, value.EnvelopeBindingSHA256) ||
		value.Epoch == 0 || !validHolder(value.Holder) || !validRecordRef(value.AuthorizationRef) ||
		value.StartPhase != "S2 PRELOCK_OWNER" {
		return invalidBootstrapRecord("owner")
	}
	if value.Epoch == 1 {
		if value.PreviousEpoch != nil || value.TakeoverProofRef != nil {
			return invalidBootstrapRecord("epoch-one takeover fields")
		}
	} else if value.PreviousEpoch == nil || *value.PreviousEpoch+1 != value.Epoch ||
		value.TakeoverProofRef == nil || !validRecordRef(*value.TakeoverProofRef) {
		return invalidBootstrapRecord("takeover chain")
	}
	return nil
}

func (value *BootstrapHeartbeatV1) maximumBytes() int   { return MaxBootstrapHeartbeatV1Bytes }
func (value *BootstrapHeartbeatV1) hashValue() string   { return value.RecordSHA256 }
func (value *BootstrapHeartbeatV1) setHash(hash string) { value.RecordSHA256 = hash }
func (value *BootstrapHeartbeatV1) validateCore() error {
	if value.Schema != BootstrapHeartbeatSchemaV1 ||
		!validProtocolIdentity(value.Project, value.Environment, value.OperationID, value.PlanID) ||
		value.WorkflowID != bootstrap.WorkflowID ||
		!validLineageHashes(value.EnvelopeSHA256, value.EnvelopeBindingSHA256) ||
		!validRecordRef(value.OwnerRef) || value.Epoch == 0 ||
		!sessionIDPattern.MatchString(value.HolderSessionID) ||
		value.Sequence == 0 || !validUTC(value.EmittedAt) {
		return invalidBootstrapRecord("bootstrap heartbeat")
	}
	if value.Sequence == 1 {
		if value.PreviousHeartbeatRef != nil {
			return invalidBootstrapRecord("first heartbeat predecessor")
		}
	} else if value.PreviousHeartbeatRef == nil || !validRecordRef(*value.PreviousHeartbeatRef) {
		return invalidBootstrapRecord("heartbeat predecessor")
	}
	return nil
}

func (value *BootstrapPhaseClaimV1) maximumBytes() int   { return MaxBootstrapPhaseClaimV1Bytes }
func (value *BootstrapPhaseClaimV1) hashValue() string   { return value.RecordSHA256 }
func (value *BootstrapPhaseClaimV1) setHash(hash string) { value.RecordSHA256 = hash }
func (value *BootstrapPhaseClaimV1) validateCore() error {
	if value.Schema != BootstrapPhaseClaimSchemaV1 ||
		!validProtocolIdentity(value.Project, value.Environment, value.OperationID, value.PlanID) ||
		value.WorkflowID != bootstrap.WorkflowID ||
		!validLineageHashes(value.PlanV1Hash, value.PlanDocumentSHA256, value.ContractHash, value.EnvelopeSHA256, value.EnvelopeBindingSHA256, value.ObservationRevision) ||
		!canonicalIDPattern.MatchString(value.StepID) || value.Attempt == 0 ||
		value.ApprovalRef == "" || value.ExecutingIdentity == "" ||
		!validUTC(value.ObservedAt) || !validUTC(value.ObservationValidUntil) ||
		!value.ObservedAt.Before(value.ObservationValidUntil) ||
		!validUTC(value.ClaimedAt) || value.ClaimedAt.Before(value.ObservedAt) ||
		!value.ClaimedAt.Before(value.ObservationValidUntil) ||
		len(value.Resources) == 0 || value.Phase == "" {
		return invalidBootstrapRecord("phase claim")
	}
	if err := validateEmbeddedApproval(value.Approval); err != nil ||
		value.Approval.Project != value.Project || value.Approval.Environment != value.Environment ||
		value.Approval.OperationID != value.OperationID || value.Approval.PlanID != value.PlanID ||
		value.Approval.PlanV1Hash != value.PlanV1Hash ||
		value.Approval.PlanDocumentSHA256 != value.PlanDocumentSHA256 ||
		value.Approval.ContractHash != value.ContractHash ||
		value.Approval.EnvelopeBindingSHA256 != value.EnvelopeBindingSHA256 ||
		value.ClaimedAt.Before(value.Approval.ApprovedAt) ||
		!value.ClaimedAt.Before(value.Approval.ValidUntil) {
		return invalidBootstrapRecord("claim approval")
	}
	if err := validateClaimPermissionEvidence(*value); err != nil {
		return err
	}
	if !validClaimAuthority(value.Phase, value.Authority) {
		return invalidBootstrapRecord("claim authority")
	}
	for _, authorityTime := range authorityProviderTimes(value.Authority) {
		if value.ClaimedAt.Before(authorityTime) {
			return invalidBootstrapRecord("claim authority time")
		}
	}
	seen := make(map[string]struct{}, len(value.Resources))
	for _, resource := range value.Resources {
		if !canonicalIDPattern.MatchString(resource.ResourceID) ||
			resource.Project != value.Project || resource.ProviderID == "" ||
			!sha256Pattern.MatchString(resource.DesiredStateFingerprint) ||
			!sha256Pattern.MatchString(resource.ObservationFingerprint) ||
			(resource.ObservationClass != ObservationAbsent &&
				resource.ObservationClass != ObservationPartial &&
				resource.ObservationClass != ObservationDesired) {
			return invalidBootstrapRecord("claim resource")
		}
		if _, exists := seen[resource.ResourceID]; exists {
			return invalidBootstrapRecord("duplicate claim resource")
		}
		seen[resource.ResourceID] = struct{}{}
	}
	return nil
}

func validClaimAuthority(phase bootstrap.IntentKind, value ClaimAuthorityV1) bool {
	ownerAbsent := value.OwnerRef == "" && value.Owner == nil && value.OwnerSHA256 == "" &&
		value.OwnerHeartbeatRef == "" && value.OwnerHeartbeat == nil && value.OwnerHeartbeatSHA256 == "" &&
		value.OwnerEpoch == 0 && value.HolderSessionID == ""
	lockAbsent := value.LockRef == "" && value.Lock == nil && value.LockSHA256 == "" && value.AcquisitionID == ""
	switch value.Kind {
	case AuthorityApproval:
		return phase == bootstrap.IntentAuditBootstrap && ownerAbsent && lockAbsent
	case AuthorityBootstrapOwner:
		return (phase == bootstrap.IntentControlBucket || phase == bootstrap.IntentBootstrapLock) &&
			validOwnerAuthority(value) && lockAbsent
	case AuthorityLockV2:
		return phase != bootstrap.IntentAuditBootstrap &&
			phase != bootstrap.IntentBootstrapOwner &&
			phase != bootstrap.IntentControlBucket &&
			phase != bootstrap.IntentBootstrapLock &&
			validOwnerAuthority(value) && value.LockRef != "" && value.Lock != nil &&
			validDescriptor(*value.Lock) && sha256Pattern.MatchString(value.LockSHA256) &&
			sessionIDPattern.MatchString(value.AcquisitionID)
	}
	return false
}

func validOwnerAuthority(value ClaimAuthorityV1) bool {
	return value.OwnerRef != "" && value.Owner != nil && validDescriptor(*value.Owner) &&
		sha256Pattern.MatchString(value.OwnerSHA256) &&
		value.OwnerHeartbeatRef != "" && value.OwnerHeartbeat != nil &&
		validDescriptor(*value.OwnerHeartbeat) &&
		sha256Pattern.MatchString(value.OwnerHeartbeatSHA256) &&
		value.OwnerEpoch > 0 && sessionIDPattern.MatchString(value.HolderSessionID)
}

func authorityProviderTimes(value ClaimAuthorityV1) []time.Time {
	result := make([]time.Time, 0, 3)
	for _, descriptor := range []*ProviderObjectDescriptorV1{value.Owner, value.OwnerHeartbeat, value.Lock} {
		if descriptor != nil {
			result = append(result, descriptor.TimeCreated)
		}
	}
	return result
}

func earliestTime(values ...time.Time) time.Time {
	result := values[0]
	for _, value := range values[1:] {
		if value.Before(result) {
			result = value
		}
	}
	return result
}

func (value *BootstrapPhaseResultV1) maximumBytes() int   { return MaxBootstrapPhaseResultV1Bytes }
func (value *BootstrapPhaseResultV1) hashValue() string   { return value.RecordSHA256 }
func (value *BootstrapPhaseResultV1) setHash(hash string) { value.RecordSHA256 = hash }
func (value *BootstrapPhaseResultV1) validateCore() error {
	if value.Schema != BootstrapPhaseResultSchemaV1 ||
		!validProtocolIdentity(value.Project, value.Environment, value.OperationID, value.PlanID) ||
		value.WorkflowID != bootstrap.WorkflowID ||
		!validLineageHashes(value.PlanV1Hash, value.PlanDocumentSHA256, value.ContractHash, value.EnvelopeSHA256, value.EnvelopeBindingSHA256, value.ClaimSHA256) ||
		value.Phase == "" || !canonicalIDPattern.MatchString(value.StepID) || value.Attempt == 0 ||
		value.ClaimRef == "" || !validDescriptor(value.Claim) ||
		value.Outcome == "" || len(value.Resources) == 0 ||
		value.ErrorClass == "" || value.NextLifecycleState == "" ||
		!validUTC(value.RecordedAt) {
		return invalidBootstrapRecord("phase result")
	}
	seen := make(map[string]struct{}, len(value.Resources))
	for _, resource := range value.Resources {
		if !validServiceAccountCreation(resource, value.Project) {
			return invalidBootstrapRecord("service account creation evidence")
		}
		if !validNetworkCreation(resource, value.Project, value.RecordedAt) {
			return invalidBootstrapRecord("network creation evidence")
		}
		if !canonicalIDPattern.MatchString(resource.ResourceID) || resource.ProviderID == "" ||
			(resource.Outcome != ResultCreated && resource.Outcome != ResultDesired &&
				resource.Outcome != ResultNone && resource.Outcome != ResultUnknown &&
				resource.Outcome != ResultConflict) ||
			!sha256Pattern.MatchString(resource.ObservedStateFingerprint) ||
			(resource.ProviderDescriptorSHA256 != "" && !sha256Pattern.MatchString(resource.ProviderDescriptorSHA256)) {
			return invalidBootstrapRecord("result resource")
		}
		if (resource.Outcome == ResultCreated || resource.Outcome == ResultDesired) &&
			resource.ProviderDescriptorSHA256 == "" {
			return invalidBootstrapRecord("successful result descriptor")
		}
		if _, exists := seen[resource.ResourceID]; exists {
			return invalidBootstrapRecord("duplicate result resource")
		}
		seen[resource.ResourceID] = struct{}{}
	}
	if value.Outcome != aggregateResultOutcome(value.Resources) || !validResultDisposition(value) {
		return invalidBootstrapRecord("result aggregate")
	}
	return nil
}

func aggregateResultOutcome(resources []BootstrapResultResourceV1) string {
	hasCreated, hasNotOccurred := false, false
	allDesired := true
	for _, resource := range resources {
		switch resource.Outcome {
		case ResultConflict:
			return ResultConflict
		case ResultUnknown:
			return ResultUnknown
		case ResultCreated:
			hasCreated, allDesired = true, false
		case ResultNone:
			hasNotOccurred, allDesired = true, false
		case ResultDesired:
		default:
			return ""
		}
	}
	if hasCreated && hasNotOccurred {
		return ResultUnknown
	}
	if hasCreated {
		return ResultCreated
	}
	if allDesired {
		return ResultDesired
	}
	return ResultNone
}

func validResultDisposition(value *BootstrapPhaseResultV1) bool {
	validError := value.ErrorClass == ResultErrorNone || value.ErrorClass == ResultErrorTransient ||
		value.ErrorClass == ResultErrorTimeout || value.ErrorClass == ResultErrorValidation ||
		value.ErrorClass == ResultErrorPermission || value.ErrorClass == ResultErrorStaleFingerprint ||
		value.ErrorClass == ResultErrorConflict || value.ErrorClass == ResultErrorUnknown
	if !validError {
		return false
	}
	switch value.Outcome {
	case ResultCreated, ResultDesired:
		return value.ErrorClass == ResultErrorNone && value.NextLifecycleState == ResultContinue
	case ResultUnknown:
		return value.ErrorClass == ResultErrorUnknown && value.NextLifecycleState == ResultRecoveryRequired
	case ResultConflict:
		return value.ErrorClass == ResultErrorConflict && value.NextLifecycleState == ResultRecoveryRequired
	case ResultNone:
		return value.ErrorClass != ResultErrorNone &&
			(value.NextLifecycleState == ResultRetry || value.NextLifecycleState == ResultPaused)
	default:
		return false
	}
}

func (value *LockRecordV2) maximumBytes() int   { return MaxLockRecordV2Bytes }
func (value *LockRecordV2) hashValue() string   { return value.RecordSHA256 }
func (value *LockRecordV2) setHash(hash string) { value.RecordSHA256 = hash }
func (value *LockRecordV2) validateCore() error {
	if value.Schema != LockRecordSchemaV2 || value.Project == "" ||
		!environmentPattern.MatchString(value.Environment) || value.Readers == nil ||
		len(value.Readers) != 0 || value.CLIVersion == "" {
		return invalidBootstrapRecord("lock")
	}
	switch value.State {
	case LockStateReleased:
		if value.WorkflowID != "" || value.OperationID != "" || value.PlanID != "" ||
			value.PlanV1Hash != "" || value.PlanDocumentSHA256 != "" || value.ContractHash != "" ||
			value.EnvelopeSHA256 != "" || value.EnvelopeBindingSHA256 != "" ||
			value.AcquisitionID != "" || value.Holder != nil || value.AcquiredAt != nil ||
			value.HeartbeatAt != nil || value.LeaseUntil != nil ||
			value.AuthorizationValidUntil != nil || value.ExcludesHostAutomations ||
			value.Client != nil {
			return invalidBootstrapRecord("released lock fields")
		}
	case LockStateHeld:
		if !validProtocolIdentity(value.Project, value.Environment, value.OperationID, value.PlanID) ||
			(value.WorkflowID != bootstrap.WorkflowID && value.WorkflowID != domain.ProvisioningWorkflowID) ||
			!validLineageHashes(value.PlanV1Hash, value.PlanDocumentSHA256, value.ContractHash, value.EnvelopeSHA256, value.EnvelopeBindingSHA256) ||
			!sessionIDPattern.MatchString(value.AcquisitionID) ||
			value.AcquisitionID == strings.Repeat("0", 32) ||
			value.Holder == nil || !validHolder(*value.Holder) ||
			value.AcquiredAt == nil || value.HeartbeatAt == nil || value.LeaseUntil == nil ||
			value.AuthorizationValidUntil == nil ||
			!validUTC(*value.AcquiredAt) || !validUTC(*value.HeartbeatAt) ||
			!validUTC(*value.LeaseUntil) || !validUTC(*value.AuthorizationValidUntil) ||
			value.HeartbeatAt.Before(*value.AcquiredAt) ||
			!value.LeaseUntil.Equal(value.HeartbeatAt.Add(300*time.Second)) ||
			!value.HeartbeatAt.Before(*value.AuthorizationValidUntil) ||
			!value.ExcludesHostAutomations || value.Client == nil ||
			value.Client.Schema != LockClientSchemaV1 || value.Client.HeartbeatSequence == 0 {
			return invalidBootstrapRecord("held lock fields")
		}
	default:
		return invalidBootstrapRecord("lock state")
	}
	return nil
}

func (value *BootstrapLockAdoptedV1) maximumBytes() int   { return MaxBootstrapLockAdoptedV1Bytes }
func (value *BootstrapLockAdoptedV1) hashValue() string   { return value.RecordSHA256 }
func (value *BootstrapLockAdoptedV1) setHash(hash string) { value.RecordSHA256 = hash }
func (value *BootstrapLockAdoptedV1) validateCore() error {
	if value.Schema != BootstrapLockAdoptedSchemaV1 ||
		!validProtocolIdentity(value.Project, value.Environment, value.OperationID, value.PlanID) ||
		value.WorkflowID != bootstrap.WorkflowID ||
		!validLineageHashes(value.PlanV1Hash, value.PlanDocumentSHA256, value.ContractHash,
			value.EnvelopeSHA256, value.EnvelopeBindingSHA256, value.OwnerSHA256,
			value.LockSHA256, value.FirstLockHeartbeatSHA256,
			value.PendingHarnessIntegritySHA256) ||
		value.OwnerRef == "" || value.OwnerEpoch == 0 ||
		!sessionIDPattern.MatchString(value.HolderSessionID) ||
		value.LockRef == "" || !validDescriptor(value.Lock) ||
		!sessionIDPattern.MatchString(value.AcquisitionID) ||
		!validDescriptor(value.FirstLockHeartbeat) ||
		!validRecordRef(value.PendingHarnessRef) ||
		value.PendingHarnessRef.RecordSHA256 != value.PendingHarnessIntegritySHA256 ||
		!validUTC(value.AdoptedAt) ||
		value.AdoptedAt.Before(value.Lock.TimeCreated) ||
		value.AdoptedAt.Before(value.FirstLockHeartbeat.TimeCreated) ||
		value.AdoptedAt.Before(value.PendingHarnessRef.Descriptor.TimeCreated) {
		return invalidBootstrapRecord("lock adoption")
	}
	return nil
}

func (value *BootstrapContinuationV1) maximumBytes() int   { return MaxBootstrapContinuationV1Bytes }
func (value *BootstrapContinuationV1) hashValue() string   { return value.RecordSHA256 }
func (value *BootstrapContinuationV1) setHash(hash string) { value.RecordSHA256 = hash }
func (value *BootstrapContinuationV1) validateCore() error {
	if value.Schema != BootstrapContinuationSchemaV1 ||
		!validProtocolIdentity(value.Project, value.Environment, value.OperationID, value.PlanID) ||
		value.WorkflowID != bootstrap.WorkflowID ||
		!validLineageHashes(value.PlanV1Hash, value.PlanDocumentSHA256, value.ContractHash,
			value.EnvelopeSHA256, value.EnvelopeBindingSHA256) ||
		value.Sequence == 0 || !validPrincipal(value.ApprovedBy) ||
		value.ApprovalClass != domain.ApprovalSecuritySensitive ||
		!validUTC(value.ApprovedAt) || !validUTC(value.ValidUntil) ||
		!value.ApprovedAt.Before(value.ValidUntil) ||
		value.AllowedAction != ContinuationForwardRepair {
		return invalidBootstrapRecord("continuation")
	}
	if value.Sequence == 1 {
		if value.PreviousContinuationRef != nil {
			return invalidBootstrapRecord("first continuation predecessor")
		}
	} else if value.PreviousContinuationRef == nil || !validRecordRef(*value.PreviousContinuationRef) {
		return invalidBootstrapRecord("continuation predecessor")
	}
	return nil
}

func validateEmbeddedApproval(value BootstrapApprovalProofV2) error {
	if err := value.validateCore(); err != nil || !sha256Pattern.MatchString(value.RecordSHA256) {
		return invalidBootstrapRecord("embedded approval")
	}
	supplied := value.RecordSHA256
	value.RecordSHA256 = ""
	encoded, err := json.Marshal(value)
	if err != nil {
		return invalidBootstrapRecord("embedded approval encoding")
	}
	digest := sha256.Sum256(encoded)
	if hex.EncodeToString(digest[:]) != supplied {
		return invalidBootstrapRecord("embedded approval integrity")
	}
	return nil
}

func sealBootstrapRecord[T selfHashRecord](value T) ([]byte, error) {
	return sealSelfHash(value)
}

func parseBootstrapRecord[T selfHashRecord](encoded []byte, value T) (T, error) {
	if err := decodeSelfHash(encoded, value); err != nil {
		return value, err
	}
	return value, nil
}

func SealBootstrapApprovalProofV2(value BootstrapApprovalProofV2) (BootstrapApprovalProofV2, []byte, error) {
	encoded, err := sealBootstrapRecord(&value)
	return value, encoded, err
}
func ParseBootstrapApprovalProofV2(encoded []byte) (BootstrapApprovalProofV2, error) {
	value, err := parseBootstrapRecord(encoded, &BootstrapApprovalProofV2{})
	if err != nil {
		return BootstrapApprovalProofV2{}, err
	}
	return *value, nil
}
func SealBootstrapEnvelopeV2(value BootstrapEnvelopeV2) (BootstrapEnvelopeV2, []byte, error) {
	encoded, err := sealBootstrapRecord(&value)
	return value, encoded, err
}

// VerifyBootstrapEnvelopeV2 checks the supplied seal and returns a detached
// canonical copy. Integrity verification does not grant approval or provider authority.
func VerifyBootstrapEnvelopeV2(value BootstrapEnvelopeV2) (BootstrapEnvelopeV2, []byte, error) {
	encoded, err := jsonCanonical(value)
	if err != nil {
		return BootstrapEnvelopeV2{}, nil, err
	}
	verified, err := ParseBootstrapEnvelopeV2(encoded)
	if err != nil {
		return BootstrapEnvelopeV2{}, nil, err
	}
	return verified, encoded, nil
}

func ParseBootstrapEnvelopeV2(encoded []byte) (BootstrapEnvelopeV2, error) {
	value, err := parseBootstrapRecord(encoded, &BootstrapEnvelopeV2{})
	if err != nil {
		return BootstrapEnvelopeV2{}, err
	}
	return *value, nil
}
func SealBootstrapOwnerV1(value BootstrapOwnerV1) (BootstrapOwnerV1, []byte, error) {
	encoded, err := sealBootstrapRecord(&value)
	return value, encoded, err
}
func ParseBootstrapOwnerV1(encoded []byte) (BootstrapOwnerV1, error) {
	value, err := parseBootstrapRecord(encoded, &BootstrapOwnerV1{})
	if err != nil {
		return BootstrapOwnerV1{}, err
	}
	return *value, nil
}
func SealBootstrapHeartbeatV1(value BootstrapHeartbeatV1) (BootstrapHeartbeatV1, []byte, error) {
	encoded, err := sealBootstrapRecord(&value)
	return value, encoded, err
}
func ParseBootstrapHeartbeatV1(encoded []byte) (BootstrapHeartbeatV1, error) {
	value, err := parseBootstrapRecord(encoded, &BootstrapHeartbeatV1{})
	if err != nil {
		return BootstrapHeartbeatV1{}, err
	}
	return *value, nil
}
func SealBootstrapPhaseClaimV1(value BootstrapPhaseClaimV1) (BootstrapPhaseClaimV1, []byte, error) {
	encoded, err := sealBootstrapRecord(&value)
	return value, encoded, err
}
func ParseBootstrapPhaseClaimV1(encoded []byte) (BootstrapPhaseClaimV1, error) {
	value, err := parseBootstrapRecord(encoded, &BootstrapPhaseClaimV1{})
	if err != nil {
		return BootstrapPhaseClaimV1{}, err
	}
	return *value, nil
}
func SealBootstrapPhaseResultV1(value BootstrapPhaseResultV1) (BootstrapPhaseResultV1, []byte, error) {
	encoded, err := sealBootstrapRecord(&value)
	return value, encoded, err
}
func ParseBootstrapPhaseResultV1(encoded []byte) (BootstrapPhaseResultV1, error) {
	value, err := parseBootstrapRecord(encoded, &BootstrapPhaseResultV1{})
	if err != nil {
		return BootstrapPhaseResultV1{}, err
	}
	return *value, nil
}
func SealLockRecordV2(value LockRecordV2) (LockRecordV2, []byte, error) {
	encoded, err := sealBootstrapRecord(&value)
	return value, encoded, err
}
func ParseLockRecordV2(encoded []byte) (LockRecordV2, error) {
	value, err := parseBootstrapRecord(encoded, &LockRecordV2{})
	if err != nil {
		return LockRecordV2{}, err
	}
	return *value, nil
}
func SealBootstrapLockAdoptedV1(value BootstrapLockAdoptedV1) (BootstrapLockAdoptedV1, []byte, error) {
	encoded, err := sealBootstrapRecord(&value)
	return value, encoded, err
}
func ParseBootstrapLockAdoptedV1(encoded []byte) (BootstrapLockAdoptedV1, error) {
	value, err := parseBootstrapRecord(encoded, &BootstrapLockAdoptedV1{})
	if err != nil {
		return BootstrapLockAdoptedV1{}, err
	}
	return *value, nil
}
func SealBootstrapContinuationV1(value BootstrapContinuationV1) (BootstrapContinuationV1, []byte, error) {
	encoded, err := sealBootstrapRecord(&value)
	return value, encoded, err
}
func ParseBootstrapContinuationV1(encoded []byte) (BootstrapContinuationV1, error) {
	value, err := parseBootstrapRecord(encoded, &BootstrapContinuationV1{})
	if err != nil {
		return BootstrapContinuationV1{}, err
	}
	return *value, nil
}

// ValidateRenewedLockV2 proves that a CAS renewal changed only the fields
// allowed by the V2 protocol and advanced its heartbeat by one sequence.
func ValidateRenewedLockV2(previous, next LockRecordV2) error {
	if previous.State != LockStateHeld || next.State != LockStateHeld ||
		previous.Client == nil || next.Client == nil ||
		next.Client.HeartbeatSequence != previous.Client.HeartbeatSequence+1 ||
		next.HeartbeatAt == nil || previous.HeartbeatAt == nil ||
		previous.LeaseUntil == nil || previous.AuthorizationValidUntil == nil ||
		!next.HeartbeatAt.Before(*previous.LeaseUntil) ||
		!next.HeartbeatAt.Before(*previous.AuthorizationValidUntil) ||
		!next.HeartbeatAt.After(*previous.HeartbeatAt) ||
		next.RecordSHA256 == previous.RecordSHA256 {
		return invalidBootstrapRecord("lock renewal progression")
	}
	left, right := previous, next
	left.HeartbeatAt, right.HeartbeatAt = nil, nil
	left.LeaseUntil, right.LeaseUntil = nil, nil
	left.Client, right.Client = nil, nil
	left.CLIVersion, right.CLIVersion = "", ""
	left.RecordSHA256, right.RecordSHA256 = "", ""
	if !equalCanonicalValue(left, right) {
		return invalidBootstrapRecord("lock renewal immutable fields")
	}
	return next.validateCore()
}

// ValidateClaimResultBinding rejects results that do not identify the exact
// verified claim and its resource set.
func ValidateClaimResultBinding(claim BootstrapPhaseClaimV1, claimRef RecordRefV1, result BootstrapPhaseResultV1) error {
	if result.Project != claim.Project || result.Environment != claim.Environment ||
		result.WorkflowID != claim.WorkflowID || result.OperationID != claim.OperationID || result.PlanID != claim.PlanID ||
		result.PlanV1Hash != claim.PlanV1Hash || result.PlanDocumentSHA256 != claim.PlanDocumentSHA256 ||
		result.ContractHash != claim.ContractHash || result.EnvelopeSHA256 != claim.EnvelopeSHA256 ||
		result.EnvelopeBindingSHA256 != claim.EnvelopeBindingSHA256 ||
		result.Phase != claim.Phase || result.StepID != claim.StepID ||
		result.Attempt != claim.Attempt || result.ClaimRef != claimRef.Name ||
		result.Claim != claimRef.Descriptor || result.ClaimSHA256 != claim.RecordSHA256 ||
		result.RecordedAt.Before(claim.ClaimedAt) ||
		len(result.Resources) != len(claim.Resources) {
		return invalidBootstrapRecord("claim/result binding")
	}
	want := make([]string, len(claim.Resources))
	got := make([]string, len(result.Resources))
	for index := range claim.Resources {
		if evidence := result.Resources[index].NetworkCreation; evidence != nil && (evidence.InsertTime.Before(claim.ClaimedAt) || evidence.CreationTime.Before(claim.ClaimedAt)) {
			return invalidBootstrapRecord("creation predates claim")
		}
		want[index] = claim.Resources[index].ResourceID
		got[index] = result.Resources[index].ResourceID
		if result.Resources[index].ProviderID != claim.Resources[index].ProviderID ||
			result.Resources[index].ObservedStateFingerprint != claim.Resources[index].DesiredStateFingerprint {
			return invalidBootstrapRecord("claim/result resource binding")
		}
	}
	if !slices.Equal(want, got) {
		return invalidBootstrapRecord("claim/result resource order")
	}
	if result.ErrorClass == ResultErrorNone {
		if !result.CallIssued {
			return invalidBootstrapRecord("successful result aggregate")
		}
	}
	return nil
}

func hashCanonicalJSON(value any) (string, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", fmt.Errorf("%w: canonical hash encoding", ErrInvalidBootstrapRecord)
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}
