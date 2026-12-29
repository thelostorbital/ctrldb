// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

const networkCleanupSchema = "ctrldb.ctrlboard.dev/bootstrap-network-cleanup/v1"

var cleanupRequestIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// BootstrapNetworkCleanupV1 is a create-only deletion intent. Its original
// claim/result references and exact network/route incarnations are read from
// immutable provider storage, never inferred from labels or current names.
type BootstrapNetworkCleanupV1 struct {
	CompensationEvidence bootstrap.PermissionEvidence `json:"compensationEvidence"`
	Schema               string                       `json:"schema"`
	RequestID            string                       `json:"requestId,omitempty"`
	Authorization        BootstrapPhaseClaimV1        `json:"authorization"`
	CreationClaim        RecordRefV1                  `json:"creationClaim"`
	CreationResult       RecordRefV1                  `json:"creationResult"`
	Resource             BootstrapResultResourceV1    `json:"resource"`
	RecordSHA256         string                       `json:"recordSha256"`
}

func (value *BootstrapNetworkCleanupV1) maximumBytes() int {
	return MaxBootstrapPhaseClaimV1Bytes + MaxBootstrapPhaseResultV1Bytes
}
func (value *BootstrapNetworkCleanupV1) hashValue() string   { return value.RecordSHA256 }
func (value *BootstrapNetworkCleanupV1) setHash(hash string) { value.RecordSHA256 = hash }
func (value *BootstrapNetworkCleanupV1) validateCore() error {
	auth := value.Authorization
	permissionClaim := auth
	permissionClaim.PermissionEvidence = &value.CompensationEvidence
	if err := validateClaimPermissionEvidence(permissionClaim); err != nil {
		return err
	}
	encoded, err := json.Marshal(auth)
	if err != nil {
		return invalidBootstrapRecord("cleanup authorization")
	}
	if _, err := ParseBootstrapPhaseClaimV1(encoded); err != nil {
		return err
	}
	if value.Schema != networkCleanupSchema || (value.RequestID != "" && ((auth.Phase != bootstrap.IntentNetwork && auth.Phase != bootstrap.IntentSubnet) || !cleanupRequestIDPattern.MatchString(value.RequestID))) || auth.Authority.Kind != AuthorityLockV2 ||
		!cleanupResourceMatches(auth, value.Resource) ||
		!validNetworkCreation(value.Resource, auth.Project, auth.ClaimedAt) ||
		!validDescriptor(value.CreationClaim.Descriptor) || !validDescriptor(value.CreationResult.Descriptor) ||
		!sha256Pattern.MatchString(value.CreationClaim.RecordSHA256) || !sha256Pattern.MatchString(value.CreationResult.RecordSHA256) ||
		auth.ClaimedAt.Before(value.CreationClaim.Descriptor.TimeCreated) || auth.ClaimedAt.Before(value.CreationResult.Descriptor.TimeCreated) {
		return invalidBootstrapRecord("network cleanup intent")
	}
	claimName, err := BootstrapClaimObjectName(auth.Environment, auth.OperationID, auth.StepID, auth.Attempt)
	if err != nil || value.CreationClaim.Name != claimName.String() {
		return invalidBootstrapRecord("cleanup claim path")
	}
	resultName, err := BootstrapResultObjectName(auth.Environment, auth.OperationID, auth.StepID, auth.Attempt)
	if err != nil || value.CreationResult.Name != resultName.String() {
		return invalidBootstrapRecord("cleanup result path")
	}
	return nil
}

// cleanupResourceMatches selects one resource from the complete authorized
// step. It never narrows the step authorization or infers custody for siblings.
func cleanupResourceMatches(auth BootstrapPhaseClaimV1, resource BootstrapResultResourceV1) bool {
	proof := resource.NetworkCreation
	if proof == nil {
		return false
	}
	prefix := "projects/" + auth.Project + "/global/"
	switch auth.Phase {
	case bootstrap.IntentNetwork:
		if len(auth.Resources) != 1 || len(proof.Routes) != 1 || !strings.HasPrefix(resource.ProviderID, prefix+"networks/") {
			return false
		}
	case bootstrap.IntentSubnet:
		if len(auth.Resources) != 1 || len(proof.Routes) != 1 || !strings.HasPrefix(resource.ProviderID, "projects/"+auth.Project+"/regions/") {
			return false
		}
	case bootstrap.IntentFirewall:
		if len(auth.Resources) != 2 || len(proof.Routes) != 0 || !strings.HasPrefix(resource.ProviderID, prefix+"firewalls/") {
			return false
		}
	default:
		return false
	}
	for _, expected := range auth.Resources {
		if resource.ResourceID == expected.ResourceID {
			return resource.ProviderID == expected.ProviderID && resource.ObservedStateFingerprint == expected.DesiredStateFingerprint
		}
	}
	return false
}

func ParseBootstrapNetworkCleanupV1(encoded []byte) (BootstrapNetworkCleanupV1, error) {
	value, err := parseBootstrapRecord(encoded, &BootstrapNetworkCleanupV1{})
	if err != nil {
		return BootstrapNetworkCleanupV1{}, err
	}
	return *value, nil
}

func networkCleanupObjectName(environment, operationID, resourceID string, result bool) (AuditObjectName, error) {
	base, err := bootstrapOperationBase(environment, operationID)
	if err != nil || !canonicalIDPattern.MatchString(resourceID) {
		return AuditObjectName{}, invalidName("network cleanup")
	}
	suffix := "claim"
	if result {
		suffix = "result"
	}
	return AuditObjectName{value: fmt.Sprintf("%s/cleanup/%s-%s.json", base, resourceID, suffix)}, nil
}

// NetworkCleanupClaim cannot be forged or reconstructed by provider callers.
// Its one-use dispatch guard and create-only remote intent prevent blind replay.
// It grants no right to release an environment lock or resume a bootstrap.
type NetworkCleanupClaim struct {
	mutex         sync.Mutex
	store         *AuditProtocolStore
	encoded       []byte
	ref           RecordRefV1
	submissionRef RecordRefV1
	submission    *BootstrapNetworkCleanupSubmissionV1
	dispatched    bool
	submitted     bool
	completed     bool
}

func (claim *NetworkCleanupClaim) Record() (BootstrapNetworkCleanupV1, error) {
	if claim == nil || claim.store == nil {
		return BootstrapNetworkCleanupV1{}, ErrInvalidStoreRequest
	}
	return ParseBootstrapNetworkCleanupV1(claim.encoded)
}

// ClaimNetworkCleanup verifies both original records and current lock authority
// before persisting the exact cleanup intent. Existing intent objects are never
// adopted, overwritten, or treated as permission to retry an unknown deletion.
func (store *AuditProtocolStore) ClaimNetworkCleanup(ctx context.Context, authorization StoragePhaseAuthorization, compensation bootstrap.PermissionEvidence) (*NetworkCleanupClaim, error) {
	if authorization.Phase != bootstrap.IntentNetwork || len(authorization.Resources) != 1 {
		return nil, ErrInvalidStoreRequest
	}
	return store.claimNetworkResourceCleanup(ctx, authorization, compensation, authorization.Resources[0].ResourceID)
}

// ClaimSubnetCleanup admits the original regional subnet and its recorded
// automatic route under the same immutable, one-use compensation protocol.
func (store *AuditProtocolStore) ClaimSubnetCleanup(ctx context.Context, authorization StoragePhaseAuthorization, compensation bootstrap.PermissionEvidence) (*NetworkCleanupClaim, error) {
	if authorization.Phase != bootstrap.IntentSubnet || len(authorization.Resources) != 1 {
		return nil, ErrInvalidStoreRequest
	}
	return store.claimNetworkResourceCleanup(ctx, authorization, compensation, authorization.Resources[0].ResourceID)
}

// ClaimFirewallCleanup admits exactly one original firewall from the immutable
// two-firewall phase result. The sibling requires its own create-only intent.
func (store *AuditProtocolStore) ClaimFirewallCleanup(ctx context.Context, authorization StoragePhaseAuthorization, compensation bootstrap.PermissionEvidence, resourceID string) (*NetworkCleanupClaim, error) {
	if authorization.Phase != bootstrap.IntentFirewall || !canonicalIDPattern.MatchString(resourceID) {
		return nil, ErrInvalidStoreRequest
	}
	return store.claimNetworkResourceCleanup(ctx, authorization, compensation, resourceID)
}

func (store *AuditProtocolStore) claimNetworkResourceCleanup(ctx context.Context, authorization StoragePhaseAuthorization, compensation bootstrap.PermissionEvidence, resourceID string) (*NetworkCleanupClaim, error) {
	if store == nil || ctx == nil || store.control == nil ||
		authorization.Authority.Kind != AuthorityLockV2 {
		return nil, ErrInvalidStoreRequest
	}
	if err := bootstrap.ValidateCompensationPermissionEvidence(store.plan, authorization.StepID, compensation, authorization.ClaimedAt); err != nil || compensation.ObservedAt.Before(authorization.ObservedAt) {
		return nil, invalidBootstrapRecord("cleanup compensation permissions")
	}
	if err := store.validateAuthorization(ctx, authorization); err != nil {
		return nil, err
	}
	claimName, err := BootstrapClaimObjectName(store.envelope.Environment, store.envelope.OperationID, authorization.StepID, authorization.Attempt)
	if err != nil {
		return nil, err
	}
	original, err := store.audit.Read(ctx, claimName)
	if err != nil || original.Descriptor.Generation == 0 || !original.Descriptor.MatchesContent(original.Content) {
		return nil, invalidBootstrapRecord("cleanup original claim readback")
	}
	creationClaim, err := ParseBootstrapPhaseClaimV1(original.Content)
	if err != nil || creationClaim.EnvelopeSHA256 != store.envelope.EnvelopeSHA256 || creationClaim.Authority.HolderSessionID != authorization.Authority.HolderSessionID {
		return nil, invalidBootstrapRecord("cleanup original claim lineage")
	}
	claimRef := RecordRefV1{Name: claimName.String(), Descriptor: ProviderDescriptor(original.Descriptor), RecordSHA256: creationClaim.RecordSHA256}
	resultName, err := BootstrapResultObjectName(store.envelope.Environment, store.envelope.OperationID, authorization.StepID, authorization.Attempt)
	if err != nil {
		return nil, err
	}
	resultObject, err := store.audit.Read(ctx, resultName)
	if err != nil || resultObject.Descriptor.Generation == 0 || !resultObject.Descriptor.MatchesContent(resultObject.Content) {
		return nil, invalidBootstrapRecord("cleanup original result readback")
	}
	result, err := ParseBootstrapPhaseResultV1(resultObject.Content)
	if err != nil || ValidateClaimResultBinding(creationClaim, claimRef, result) != nil {
		return nil, invalidBootstrapRecord("cleanup original result binding")
	}
	var selected *BootstrapResultResourceV1
	for i := range result.Resources {
		if result.Resources[i].ResourceID == resourceID {
			if selected != nil {
				return nil, invalidBootstrapRecord("duplicate cleanup resource")
			}
			selected = &result.Resources[i]
		}
	}
	if selected == nil {
		return nil, invalidBootstrapRecord("cleanup resource absent from original result")
	}
	auth := creationClaim
	auth.Authority, auth.ObservationRevision = authorization.Authority, authorization.ObservationRevision
	auth.ObservedAt, auth.ObservationValidUntil = authorization.ObservedAt, authorization.ObservationValidUntil
	auth.Resources, auth.ClaimedAt = authorization.Resources, authorization.ClaimedAt
	auth.PermissionEvidence = cloneClaimPermissionEvidence(authorization.PermissionEvidence)
	auth, _, err = SealBootstrapPhaseClaimV1(auth)
	if err != nil {
		return nil, err
	}
	record := BootstrapNetworkCleanupV1{CompensationEvidence: compensation, Schema: networkCleanupSchema, Authorization: auth, CreationClaim: claimRef,
		CreationResult: RecordRefV1{Name: resultName.String(), Descriptor: ProviderDescriptor(resultObject.Descriptor), RecordSHA256: result.RecordSHA256},
		Resource:       *selected}
	if auth.Phase == bootstrap.IntentNetwork || auth.Phase == bootstrap.IntentSubnet {
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return nil, invalidBootstrapRecord("cleanup request identity")
		}
		nonce[6], nonce[8] = (nonce[6]&15)|64, (nonce[8]&63)|128
		record.RequestID = fmt.Sprintf("%x-%x-%x-%x-%x", nonce[0:4], nonce[4:6], nonce[6:8], nonce[8:10], nonce[10:16])
	}
	encoded, err := sealBootstrapRecord(&record)
	if err != nil {
		return nil, err
	}
	name, err := networkCleanupObjectName(auth.Environment, auth.OperationID, record.Resource.ResourceID, false)
	if err != nil {
		return nil, err
	}
	descriptor, err := store.audit.Create(ctx, name, encoded)
	if err != nil {
		return nil, err
	}
	object, err := store.audit.Read(ctx, name)
	if err != nil || descriptor.Generation == 0 || object.Descriptor != descriptor || !descriptor.MatchesContent(encoded) || !bytes.Equal(object.Content, encoded) {
		return nil, invalidBootstrapRecord("cleanup intent readback")
	}
	return &NetworkCleanupClaim{store: store, encoded: append([]byte(nil), encoded...),
		ref: RecordRefV1{Name: name.String(), Descriptor: ProviderDescriptor(descriptor), RecordSHA256: record.RecordSHA256}}, nil
}

// BeginDispatch rechecks the immutable intent and current remote ownership at
// the provider's last possible admission point. Every capability is consumed
// at most once, including when the caller subsequently loses its connection.
func (claim *NetworkCleanupClaim) BeginDispatch(ctx context.Context, now time.Time) error {
	if claim == nil || claim.store == nil || ctx == nil {
		return ErrInvalidStoreRequest
	}
	claim.mutex.Lock()
	defer claim.mutex.Unlock()
	if claim.dispatched {
		return invalidBootstrapRecord("cleanup already dispatched")
	}
	record, err := claim.Record()
	if err != nil {
		return err
	}
	auth := record.Authorization
	if err := bootstrap.ValidateCompensationPermissionEvidence(claim.store.plan, auth.StepID, record.CompensationEvidence, now); err != nil {
		return invalidBootstrapRecord("cleanup compensation permissions expired")
	}
	if !validUTC(now) || now.Before(auth.ClaimedAt) || !now.Before(auth.EvidenceValidUntil()) || !now.Before(auth.Approval.ValidUntil) {
		return invalidBootstrapRecord("cleanup authorization expired")
	}
	if _, err := bootstrap.ClaimEvidenceDeadline(claim.store.plan, auth.StepID, auth.PermissionEvidence, auth.ObservedAt, auth.ObservationValidUntil, auth.Approval.ValidUntil, now); err != nil {
		return invalidBootstrapRecord("cleanup plan or evidence expired")
	}
	name, err := networkCleanupObjectName(auth.Environment, auth.OperationID, record.Resource.ResourceID, false)
	if err != nil {
		return err
	}
	object, err := claim.store.audit.Read(ctx, name)
	if err != nil || ProviderDescriptor(object.Descriptor) != claim.ref.Descriptor || !object.Descriptor.MatchesContent(claim.encoded) || !bytes.Equal(object.Content, claim.encoded) {
		return invalidBootstrapRecord("cleanup intent changed")
	}
	if err := claim.store.validateAuthorization(ctx, StoragePhaseAuthorization{Phase: auth.Phase, StepID: auth.StepID, Attempt: auth.Attempt,
		Authority: auth.Authority, ApprovalRef: auth.ApprovalRef, Approval: auth.Approval, ExecutingIdentity: auth.ExecutingIdentity,
		ObservationRevision: auth.ObservationRevision, ObservedAt: auth.ObservedAt, ObservationValidUntil: auth.ObservationValidUntil,
		PermissionEvidence: cloneClaimPermissionEvidence(auth.PermissionEvidence),
		Resources:          auth.Resources, ClaimedAt: now}); err != nil {
		return err
	}
	claim.dispatched = true
	return nil
}

// NetworkCleanupOutcome retains operation evidence even when the final absence
// check failed. VerifiedAbsent means the original resource and any recorded
// automatic routes were independently absent, not just that the SDK succeeded.
type NetworkCleanupOutcome struct {
	VerifiedAbsent bool       `json:"verifiedAbsent"`
	OperationID    string     `json:"operationId,omitempty"`
	OperationName  string     `json:"operationName,omitempty"`
	InsertTime     *time.Time `json:"insertTime,omitempty"`
	EndTime        *time.Time `json:"endTime,omitempty"`
}

type BootstrapNetworkCleanupResultV1 struct {
	Schema        string                `json:"schema"`
	Claim         RecordRefV1           `json:"claim"`
	Submission    *RecordRefV1          `json:"submission,omitempty"`
	IncarnationID string                `json:"incarnationId"`
	Outcome       NetworkCleanupOutcome `json:"outcome"`
	RecordedAt    time.Time             `json:"recordedAt"`
	RecordSHA256  string                `json:"recordSha256"`
}

func (value *BootstrapNetworkCleanupResultV1) maximumBytes() int   { return 16384 }
func (value *BootstrapNetworkCleanupResultV1) hashValue() string   { return value.RecordSHA256 }
func (value *BootstrapNetworkCleanupResultV1) setHash(hash string) { value.RecordSHA256 = hash }
func (value *BootstrapNetworkCleanupResultV1) validateCore() error {
	if value.Schema != networkCleanupSchema+"/result" || !validDescriptor(value.Claim.Descriptor) ||
		!sha256Pattern.MatchString(value.Claim.RecordSHA256) || !validListedAuditName(value.Claim.Name) ||
		!validComputeIncarnation(value.IncarnationID) || !validUTC(value.RecordedAt) || value.RecordedAt.Before(value.Claim.Descriptor.TimeCreated) {
		return invalidBootstrapRecord("cleanup result")
	}
	if value.Submission != nil && (!validDescriptor(value.Submission.Descriptor) || !validListedAuditName(value.Submission.Name) ||
		!sha256Pattern.MatchString(value.Submission.RecordSHA256) || value.RecordedAt.Before(value.Submission.Descriptor.TimeCreated)) {
		return invalidBootstrapRecord("cleanup submission reference")
	}
	outcome := value.Outcome
	hasOperation := outcome.OperationID != "" || outcome.OperationName != "" || outcome.InsertTime != nil || outcome.EndTime != nil
	if !hasOperation && !outcome.VerifiedAbsent {
		return nil
	}
	if !validComputeIncarnation(outcome.OperationID) || !validComputeName(outcome.OperationName) || outcome.InsertTime == nil || outcome.EndTime == nil ||
		!validUTC(*outcome.InsertTime) || !validUTC(*outcome.EndTime) || outcome.InsertTime.Before(value.Claim.Descriptor.TimeCreated) ||
		outcome.EndTime.Before(*outcome.InsertTime) || outcome.EndTime.After(value.RecordedAt) {
		return invalidBootstrapRecord("cleanup deletion operation")
	}
	return nil
}

func ParseBootstrapNetworkCleanupResultV1(encoded []byte) (BootstrapNetworkCleanupResultV1, error) {
	value, err := parseBootstrapRecord(encoded, &BootstrapNetworkCleanupResultV1{})
	if err != nil {
		return BootstrapNetworkCleanupResultV1{}, err
	}
	return *value, nil
}

// RecordOutcome can run under an independent bounded context after cancellation.
// It records uncertainty without releasing ownership or enabling another delete.
func (claim *NetworkCleanupClaim) RecordOutcome(ctx context.Context, outcome NetworkCleanupOutcome, now time.Time) (RecordRefV1, error) {
	if claim == nil || claim.store == nil || ctx == nil {
		return RecordRefV1{}, ErrInvalidStoreRequest
	}
	claim.mutex.Lock()
	defer claim.mutex.Unlock()
	if !claim.dispatched || claim.completed {
		return RecordRefV1{}, invalidBootstrapRecord("cleanup result dispatch")
	}
	record, err := claim.Record()
	if err != nil {
		return RecordRefV1{}, err
	}
	if record.RequestID != "" && claim.submissionRef.Descriptor.Generation == 0 {
		return RecordRefV1{}, invalidBootstrapRecord("cleanup submission not verified")
	}
	if record.RequestID != "" {
		if claim.submission == nil || claim.submission.RequestID != record.RequestID || claim.submission.IncarnationID != record.Resource.NetworkCreation.IncarnationID {
			return RecordRefV1{}, invalidBootstrapRecord("cleanup submission binding")
		}
		s := claim.submission.Submission
		if s.OperationID == "" {
			if outcome.VerifiedAbsent || outcome.OperationID != "" || outcome.OperationName != "" || outcome.InsertTime != nil || outcome.EndTime != nil {
				return RecordRefV1{}, invalidBootstrapRecord("cleanup unobserved operation")
			}
		} else {
			hasOutcomeOperation := outcome.OperationID != "" || outcome.OperationName != "" || outcome.InsertTime != nil || outcome.EndTime != nil
			if outcome.VerifiedAbsent && !s.TransportSucceeded ||
				(hasOutcomeOperation && (outcome.OperationID != s.OperationID || outcome.OperationName != s.OperationName || outcome.InsertTime == nil || !outcome.InsertTime.Equal(*s.InsertTime) || outcome.EndTime == nil || (s.EndTime != nil && !outcome.EndTime.Equal(*s.EndTime)))) ||
				(!hasOutcomeOperation && outcome.VerifiedAbsent) {
				return RecordRefV1{}, invalidBootstrapRecord("cleanup original operation changed")
			}
		}
	}
	result := BootstrapNetworkCleanupResultV1{Schema: networkCleanupSchema + "/result", Claim: claim.ref,
		IncarnationID: record.Resource.NetworkCreation.IncarnationID, Outcome: outcome, RecordedAt: now}
	if record.RequestID != "" {
		ref := claim.submissionRef
		result.Submission = &ref
	}
	encoded, err := sealBootstrapRecord(&result)
	if err != nil {
		return RecordRefV1{}, err
	}
	name, err := networkCleanupObjectName(record.Authorization.Environment, record.Authorization.OperationID, record.Resource.ResourceID, true)
	if err != nil {
		return RecordRefV1{}, err
	}
	// Even an ambiguous write consumes the writer. Never retry with altered
	// content or infer success from a matching name after a failed dispatch.
	claim.completed = true
	descriptor, err := claim.store.audit.Create(ctx, name, encoded)
	if err != nil {
		return RecordRefV1{}, err
	}
	object, err := claim.store.audit.Read(ctx, name)
	if err != nil || descriptor.Generation == 0 || object.Descriptor != descriptor || !descriptor.MatchesContent(encoded) || !bytes.Equal(object.Content, encoded) {
		return RecordRefV1{}, invalidBootstrapRecord("cleanup result readback")
	}
	return RecordRefV1{Name: name.String(), Descriptor: ProviderDescriptor(descriptor), RecordSHA256: result.RecordSHA256}, nil
}

// Plan returns the immutable compiled plan that authorized this compensation.
func (claim *NetworkCleanupClaim) Plan() (bootstrap.CompiledPlan, error) {
	if claim == nil || claim.store == nil {
		return bootstrap.CompiledPlan{}, ErrInvalidStoreRequest
	}
	return bootstrap.ParseCompiledPlan(claim.store.envelope.Plan)
}
