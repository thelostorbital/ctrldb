// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

const (
	BootstrapEnvelopeSchemaV2     = "ctrldb.ctrlboard.dev/bootstrap-envelope/v2"
	BootstrapApprovalSchemaV2     = "ctrldb.ctrlboard.dev/bootstrap-approval/v2"
	BootstrapOwnerSchemaV1        = "ctrldb.ctrlboard.dev/bootstrap-owner/v1"
	BootstrapHeartbeatSchemaV1    = "ctrldb.ctrlboard.dev/bootstrap-heartbeat/v1"
	BootstrapPhaseClaimSchemaV1   = "ctrldb.ctrlboard.dev/bootstrap-phase-claim/v1"
	BootstrapPhaseResultSchemaV1  = "ctrldb.ctrlboard.dev/bootstrap-phase-result/v1"
	BootstrapLockAdoptedSchemaV1  = "ctrldb.ctrlboard.dev/bootstrap-lock-adopted/v1"
	LockRecordSchemaV2            = "ctrldb.ctrlboard.dev/lock/v2"
	LockClientSchemaV1            = "ctrldb.ctrlboard.dev/lock-client/v1"
	BootstrapContinuationSchemaV1 = "ctrldb.ctrlboard.dev/bootstrap-continuation/v1"

	MaxBootstrapEnvelopeV2Bytes     = 8 << 20
	MaxBootstrapApprovalV2Bytes     = 64 << 10
	MaxBootstrapOwnerV1Bytes        = 64 << 10
	MaxBootstrapHeartbeatV1Bytes    = 64 << 10
	MaxBootstrapPhaseClaimV1Bytes   = 256 << 10
	MaxBootstrapPhaseResultV1Bytes  = 256 << 10
	MaxBootstrapLockAdoptedV1Bytes  = 64 << 10
	MaxLockRecordV2Bytes            = 64 << 10
	MaxBootstrapContinuationV1Bytes = 64 << 10
	MaxPendingHarnessBytes          = 256 << 10

	AuthorityApproval       = "approval"
	AuthorityBootstrapOwner = "bootstrap-owner"
	AuthorityLockV2         = "lock-v2"

	ObservationAbsent  = "absent"
	ObservationPartial = "partial"
	ObservationDesired = "desired"

	ResultCreated  = "created"
	ResultDesired  = "desired"
	ResultNone     = "not-occurred"
	ResultUnknown  = "unknown"
	ResultConflict = "conflict"

	ResultErrorNone             = "none"
	ResultErrorTransient        = "transient"
	ResultErrorTimeout          = "timeout"
	ResultErrorValidation       = "validation"
	ResultErrorPermission       = "permission"
	ResultErrorStaleFingerprint = "stale-fingerprint"
	ResultErrorConflict         = "conflict"
	ResultErrorUnknown          = "unknown"

	ResultContinue         = "continue"
	ResultRetry            = "retry"
	ResultPaused           = "paused"
	ResultRecoveryRequired = "recovery-required"

	ContinuationForwardRepair = "forward-repair-unchanged-desired-state"
)

var (
	ErrInvalidBootstrapRecord = errors.New("invalid bootstrap protocol record")

	sessionIDPattern   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	workstationPattern = regexp.MustCompile(`^ws-[0-9a-f]{32}$`)
	hostnamePattern    = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)
	projectPattern     = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	principalPattern   = regexp.MustCompile(`^[^[:space:]@]+@[^[:space:]@]+$`)
)

// ProviderObjectDescriptorV1 is the generation-pinned integrity and server
// time view of a stored object.
type ProviderObjectDescriptorV1 struct {
	Generation  uint64    `json:"generation"`
	Size        int64     `json:"size"`
	CRC32C      uint32    `json:"crc32c"`
	TimeCreated time.Time `json:"timeCreated"`
}

func ProviderDescriptor(descriptor ObjectDescriptor) ProviderObjectDescriptorV1 {
	return ProviderObjectDescriptorV1{
		Generation:  uint64(descriptor.Generation),
		Size:        descriptor.Size,
		CRC32C:      descriptor.CRC32C,
		TimeCreated: descriptor.TimeCreated,
	}
}

func (value ProviderObjectDescriptorV1) ObjectDescriptor() ObjectDescriptor {
	return ObjectDescriptor{
		Generation:  Generation(value.Generation),
		Size:        value.Size,
		CRC32C:      value.CRC32C,
		TimeCreated: value.TimeCreated,
	}
}

type RecordRefV1 struct {
	Name         string                     `json:"name"`
	Descriptor   ProviderObjectDescriptorV1 `json:"descriptor"`
	RecordSHA256 string                     `json:"recordSha256"`
}

type BootstrapApprovalProofV2 struct {
	Schema                string               `json:"schema"`
	Project               string               `json:"project"`
	Environment           string               `json:"environment"`
	WorkflowID            string               `json:"workflowId"`
	OperationID           string               `json:"operationId"`
	PlanID                string               `json:"planId"`
	PlanV1Hash            string               `json:"planV1Hash"`
	PlanDocumentSHA256    string               `json:"planDocumentSha256"`
	ContractHash          string               `json:"contractHash"`
	EnvelopeBindingSHA256 string               `json:"envelopeBindingSha256"`
	ApprovalClass         domain.ApprovalClass `json:"approvalClass"`
	ApprovedBy            string               `json:"approvedBy"`
	ApprovedAt            time.Time            `json:"approvedAt"`
	ValidUntil            time.Time            `json:"validUntil"`
	RecordSHA256          string               `json:"recordSha256"`
}

type ExpectedObservationV2 struct {
	ResourceID              string                 `json:"resourceId"`
	Kind                    bootstrap.ResourceKind `json:"kind"`
	Name                    string                 `json:"name"`
	Project                 string                 `json:"project"`
	Location                string                 `json:"location"`
	ProviderID              string                 `json:"providerId"`
	ParentProviderID        string                 `json:"parentProviderId"`
	Permanence              bootstrap.Permanence   `json:"permanence"`
	DesiredStateFingerprint string                 `json:"desiredStateFingerprint"`
	ObservationClass        string                 `json:"observationClass"`
	ObservationFingerprint  string                 `json:"observationFingerprint"`
}

type BootstrapEnvelopeV2 struct {
	Schema                 string                   `json:"schema"`
	Project                string                   `json:"project"`
	Environment            string                   `json:"environment"`
	WorkflowID             string                   `json:"workflowId"`
	OperationID            string                   `json:"operationId"`
	PlanID                 string                   `json:"planId"`
	PlanV1Hash             string                   `json:"planV1Hash"`
	PlanDocumentSHA256     string                   `json:"planDocumentSha256"`
	ContractHash           string                   `json:"contractHash"`
	EnvelopeBindingSHA256  string                   `json:"envelopeBindingSha256"`
	ApprovingHuman         string                   `json:"approvingHuman"`
	AuditBucket            string                   `json:"auditBucket"`
	AuditBucketLocation    string                   `json:"auditBucketLocation"`
	ControlBucket          string                   `json:"controlBucket"`
	Plan                   json.RawMessage          `json:"plan"`
	Approval               BootstrapApprovalProofV2 `json:"approval"`
	ExpectedObservations   []ExpectedObservationV2  `json:"expectedObservations"`
	FirstJournalObjectName string                   `json:"firstJournalObjectName"`
	FirstJournalEntry      json.RawMessage          `json:"firstJournalEntry"`
	SealedAt               time.Time                `json:"sealedAt"`
	EnvelopeSHA256         string                   `json:"envelopeSha256"`
}

type BootstrapHolderV1 struct {
	Account       string `json:"account"`
	Impersonated  string `json:"impersonated,omitempty"`
	WorkstationID string `json:"workstationId"`
	Hostname      string `json:"hostname"`
	PID           int64  `json:"pid"`
	SessionID     string `json:"sessionId"`
}

type BootstrapOwnerV1 struct {
	Schema                string            `json:"schema"`
	Project               string            `json:"project"`
	Environment           string            `json:"environment"`
	WorkflowID            string            `json:"workflowId"`
	OperationID           string            `json:"operationId"`
	PlanID                string            `json:"planId"`
	PlanV1Hash            string            `json:"planV1Hash"`
	PlanDocumentSHA256    string            `json:"planDocumentSha256"`
	ContractHash          string            `json:"contractHash"`
	EnvelopeSHA256        string            `json:"envelopeSha256"`
	EnvelopeBindingSHA256 string            `json:"envelopeBindingSha256"`
	Epoch                 uint64            `json:"epoch"`
	Holder                BootstrapHolderV1 `json:"holder"`
	AuthorizationRef      RecordRefV1       `json:"authorizationRef"`
	StartPhase            string            `json:"startPhase"`
	PreviousEpoch         *uint64           `json:"previousEpoch,omitempty"`
	TakeoverProofRef      *RecordRefV1      `json:"takeoverProofRef,omitempty"`
	RecordSHA256          string            `json:"recordSha256"`
}

type BootstrapHeartbeatV1 struct {
	Schema                string       `json:"schema"`
	Project               string       `json:"project"`
	Environment           string       `json:"environment"`
	WorkflowID            string       `json:"workflowId"`
	OperationID           string       `json:"operationId"`
	PlanID                string       `json:"planId"`
	EnvelopeSHA256        string       `json:"envelopeSha256"`
	EnvelopeBindingSHA256 string       `json:"envelopeBindingSha256"`
	OwnerRef              RecordRefV1  `json:"ownerRef"`
	Epoch                 uint64       `json:"epoch"`
	HolderSessionID       string       `json:"holderSessionId"`
	Sequence              uint64       `json:"sequence"`
	PreviousHeartbeatRef  *RecordRefV1 `json:"previousHeartbeatRef,omitempty"`
	EmittedAt             time.Time    `json:"emittedAt"`
	RecordSHA256          string       `json:"recordSha256"`
}

type ClaimAuthorityV1 struct {
	Kind                 string                      `json:"kind"`
	OwnerRef             string                      `json:"ownerRef,omitempty"`
	Owner                *ProviderObjectDescriptorV1 `json:"owner,omitempty"`
	OwnerSHA256          string                      `json:"ownerSha256,omitempty"`
	OwnerHeartbeatRef    string                      `json:"ownerHeartbeatRef,omitempty"`
	OwnerHeartbeat       *ProviderObjectDescriptorV1 `json:"ownerHeartbeat,omitempty"`
	OwnerHeartbeatSHA256 string                      `json:"ownerHeartbeatSha256,omitempty"`
	OwnerEpoch           uint64                      `json:"ownerEpoch,omitempty"`
	HolderSessionID      string                      `json:"holderSessionId,omitempty"`
	LockRef              string                      `json:"lockRef,omitempty"`
	Lock                 *ProviderObjectDescriptorV1 `json:"lock,omitempty"`
	LockSHA256           string                      `json:"lockSha256,omitempty"`
	AcquisitionID        string                      `json:"acquisitionId,omitempty"`
}

type BootstrapPhaseClaimV1 struct {
	Schema                string                        `json:"schema"`
	Project               string                        `json:"project"`
	Environment           string                        `json:"environment"`
	WorkflowID            string                        `json:"workflowId"`
	OperationID           string                        `json:"operationId"`
	PlanID                string                        `json:"planId"`
	PlanV1Hash            string                        `json:"planV1Hash"`
	PlanDocumentSHA256    string                        `json:"planDocumentSha256"`
	ContractHash          string                        `json:"contractHash"`
	EnvelopeSHA256        string                        `json:"envelopeSha256"`
	EnvelopeBindingSHA256 string                        `json:"envelopeBindingSha256"`
	Phase                 bootstrap.IntentKind          `json:"phase"`
	StepID                string                        `json:"stepId"`
	Attempt               uint32                        `json:"attempt"`
	Authority             ClaimAuthorityV1              `json:"authority"`
	ApprovalRef           string                        `json:"approvalRef"`
	Approval              BootstrapApprovalProofV2      `json:"approval"`
	ExecutingIdentity     domain.ExecutionIdentity      `json:"executingIdentity"`
	ObservationRevision   string                        `json:"observationRevision"`
	ObservedAt            time.Time                     `json:"observedAt"`
	ObservationValidUntil time.Time                     `json:"observationValidUntil"`
	PermissionEvidence    *bootstrap.PermissionEvidence `json:"permissionEvidence,omitempty"`
	Resources             []ExpectedObservationV2       `json:"resources"`
	ClaimedAt             time.Time                     `json:"claimedAt"`
	RecordSHA256          string                        `json:"recordSha256"`
}

type BootstrapResultResourceV1 struct {
	ResourceID               string                             `json:"resourceId"`
	ProviderID               string                             `json:"providerId"`
	Outcome                  string                             `json:"outcome"`
	ObservedStateFingerprint string                             `json:"observedStateFingerprint"`
	ProviderDescriptorSHA256 string                             `json:"providerDescriptorSha256,omitempty"`
	NetworkCreation          *BootstrapNetworkCreationV1        `json:"networkCreation,omitempty"`
	ServiceAccountCreation   *BootstrapServiceAccountCreationV1 `json:"serviceAccountCreation,omitempty"`
}

type BootstrapPhaseResultV1 struct {
	Schema                string                      `json:"schema"`
	Project               string                      `json:"project"`
	Environment           string                      `json:"environment"`
	WorkflowID            string                      `json:"workflowId"`
	OperationID           string                      `json:"operationId"`
	PlanID                string                      `json:"planId"`
	PlanV1Hash            string                      `json:"planV1Hash"`
	PlanDocumentSHA256    string                      `json:"planDocumentSha256"`
	ContractHash          string                      `json:"contractHash"`
	EnvelopeSHA256        string                      `json:"envelopeSha256"`
	EnvelopeBindingSHA256 string                      `json:"envelopeBindingSha256"`
	Phase                 bootstrap.IntentKind        `json:"phase"`
	StepID                string                      `json:"stepId"`
	Attempt               uint32                      `json:"attempt"`
	ClaimRef              string                      `json:"claimRef"`
	Claim                 ProviderObjectDescriptorV1  `json:"claim"`
	ClaimSHA256           string                      `json:"claimSha256"`
	Outcome               string                      `json:"outcome"`
	CallIssued            bool                        `json:"callIssued"`
	Resources             []BootstrapResultResourceV1 `json:"resources"`
	ErrorClass            string                      `json:"errorClass"`
	NextLifecycleState    string                      `json:"nextLifecycleState"`
	RecordedAt            time.Time                   `json:"recordedAt"`
	RecordSHA256          string                      `json:"recordSha256"`
}

type LockClientV1 struct {
	Schema            string `json:"schema"`
	HeartbeatSequence uint64 `json:"heartbeatSequence"`
}

type LockRecordV2 struct {
	Schema                  string             `json:"schema"`
	Project                 string             `json:"project"`
	Environment             string             `json:"environment"`
	State                   string             `json:"state"`
	WorkflowID              string             `json:"workflowId,omitempty"`
	OperationID             string             `json:"operationId,omitempty"`
	PlanID                  string             `json:"planId,omitempty"`
	PlanV1Hash              string             `json:"planV1Hash,omitempty"`
	PlanDocumentSHA256      string             `json:"planDocumentSha256,omitempty"`
	ContractHash            string             `json:"contractHash,omitempty"`
	EnvelopeSHA256          string             `json:"envelopeSha256,omitempty"`
	EnvelopeBindingSHA256   string             `json:"envelopeBindingSha256,omitempty"`
	AcquisitionID           string             `json:"acquisitionId,omitempty"`
	Holder                  *BootstrapHolderV1 `json:"holder,omitempty"`
	AcquiredAt              *time.Time         `json:"acquiredAt,omitempty"`
	HeartbeatAt             *time.Time         `json:"heartbeatAt,omitempty"`
	LeaseUntil              *time.Time         `json:"leaseUntil,omitempty"`
	AuthorizationValidUntil *time.Time         `json:"authorizationValidUntil,omitempty"`
	ExcludesHostAutomations bool               `json:"excludesHostAutomations"`
	Readers                 []string           `json:"readers"`
	Client                  *LockClientV1      `json:"client,omitempty"`
	CLIVersion              string             `json:"cliVersion"`
	RecordSHA256            string             `json:"recordSha256"`
}

type BootstrapLockAdoptedV1 struct {
	Schema                        string                     `json:"schema"`
	Project                       string                     `json:"project"`
	Environment                   string                     `json:"environment"`
	WorkflowID                    string                     `json:"workflowId"`
	OperationID                   string                     `json:"operationId"`
	PlanID                        string                     `json:"planId"`
	PlanV1Hash                    string                     `json:"planV1Hash"`
	PlanDocumentSHA256            string                     `json:"planDocumentSha256"`
	ContractHash                  string                     `json:"contractHash"`
	EnvelopeSHA256                string                     `json:"envelopeSha256"`
	EnvelopeBindingSHA256         string                     `json:"envelopeBindingSha256"`
	OwnerRef                      string                     `json:"ownerRef"`
	OwnerSHA256                   string                     `json:"ownerSha256"`
	OwnerEpoch                    uint64                     `json:"ownerEpoch"`
	HolderSessionID               string                     `json:"holderSessionId"`
	LockRef                       string                     `json:"lockRef"`
	Lock                          ProviderObjectDescriptorV1 `json:"lock"`
	LockSHA256                    string                     `json:"lockSha256"`
	AcquisitionID                 string                     `json:"acquisitionId"`
	FirstLockHeartbeat            ProviderObjectDescriptorV1 `json:"firstLockHeartbeat"`
	FirstLockHeartbeatSHA256      string                     `json:"firstLockHeartbeatSha256"`
	PendingHarnessRef             RecordRefV1                `json:"pendingHarnessRef"`
	PendingHarnessIntegritySHA256 string                     `json:"pendingHarnessIntegritySha256"`
	AdoptedAt                     time.Time                  `json:"adoptedAt"`
	RecordSHA256                  string                     `json:"recordSha256"`
}

type BootstrapContinuationV1 struct {
	Schema                  string               `json:"schema"`
	Project                 string               `json:"project"`
	Environment             string               `json:"environment"`
	WorkflowID              string               `json:"workflowId"`
	OperationID             string               `json:"operationId"`
	PlanID                  string               `json:"planId"`
	PlanV1Hash              string               `json:"planV1Hash"`
	PlanDocumentSHA256      string               `json:"planDocumentSha256"`
	ContractHash            string               `json:"contractHash"`
	EnvelopeSHA256          string               `json:"envelopeSha256"`
	EnvelopeBindingSHA256   string               `json:"envelopeBindingSha256"`
	Sequence                uint64               `json:"sequence"`
	PreviousContinuationRef *RecordRefV1         `json:"previousContinuationRef,omitempty"`
	ApprovedBy              string               `json:"approvedBy"`
	ApprovalClass           domain.ApprovalClass `json:"approvalClass"`
	ApprovedAt              time.Time            `json:"approvedAt"`
	ValidUntil              time.Time            `json:"validUntil"`
	AllowedAction           string               `json:"allowedAction"`
	RecordSHA256            string               `json:"recordSha256"`
}

type selfHashRecord interface {
	maximumBytes() int
	hashValue() string
	setHash(string)
	validateCore() error
}

func sealSelfHash[T selfHashRecord](value T) ([]byte, error) {
	value.setHash("")
	if err := value.validateCore(); err != nil {
		return nil, err
	}
	withoutHash, err := json.Marshal(value)
	if err != nil {
		return nil, invalidBootstrapRecord("encoding")
	}
	digest := sha256.Sum256(withoutHash)
	value.setHash(hex.EncodeToString(digest[:]))
	encoded, err := json.Marshal(value)
	if err != nil || len(encoded) > value.maximumBytes() {
		return nil, invalidBootstrapRecord("record size")
	}
	return encoded, nil
}

func decodeSelfHash[T selfHashRecord](encoded []byte, value T) error {
	if len(encoded) == 0 || len(encoded) > value.maximumBytes() || !json.Valid(encoded) {
		return invalidBootstrapRecord("document")
	}
	if err := rejectUniqueJSON(encoded); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return invalidBootstrapRecord("document schema")
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return invalidBootstrapRecord("trailing data")
	}
	if err := value.validateCore(); err != nil {
		return err
	}
	supplied := value.hashValue()
	if !sha256Pattern.MatchString(supplied) {
		return invalidBootstrapRecord("record hash")
	}
	value.setHash("")
	withoutHash, err := json.Marshal(value)
	if err != nil {
		return invalidBootstrapRecord("encoding")
	}
	digest := sha256.Sum256(withoutHash)
	value.setHash(supplied)
	if hex.EncodeToString(digest[:]) != supplied {
		return invalidBootstrapRecord("integrity")
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(canonical, encoded) {
		return invalidBootstrapRecord("noncanonical encoding")
	}
	return nil
}

func rejectUniqueJSON(encoded []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.UseNumber()
	if err := consumeUniqueBootstrapValue(decoder); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return invalidBootstrapRecord("trailing data")
	}
	return nil
}

func consumeUniqueBootstrapValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil || token == nil {
		return invalidBootstrapRecord("malformed or null JSON")
	}
	delimiter, composite := token.(json.Delim)
	if !composite {
		return nil
	}
	switch delimiter {
	case '{':
		seen := make(map[string]struct{})
		for decoder.More() {
			keyToken, err := decoder.Token()
			key, ok := keyToken.(string)
			if err != nil || !ok {
				return invalidBootstrapRecord("object key")
			}
			if _, exists := seen[key]; exists {
				return invalidBootstrapRecord("duplicate field")
			}
			seen[key] = struct{}{}
			if err := consumeUniqueBootstrapValue(decoder); err != nil {
				return err
			}
		}
		_, err = decoder.Token()
	case '[':
		for decoder.More() {
			if err := consumeUniqueBootstrapValue(decoder); err != nil {
				return err
			}
		}
		_, err = decoder.Token()
	default:
		return invalidBootstrapRecord("JSON delimiter")
	}
	if err != nil {
		return invalidBootstrapRecord("malformed JSON")
	}
	return nil
}

func validProtocolIdentity(project, environment, operationID, planID string) bool {
	return projectPattern.MatchString(project) && environmentPattern.MatchString(environment) &&
		operationIDPattern.MatchString(operationID) && planIDPattern.MatchString(planID)
}

func validLineageHashes(values ...string) bool {
	for _, value := range values {
		if !sha256Pattern.MatchString(value) {
			return false
		}
	}
	return true
}

func validPrincipal(value string) bool {
	if len(value) > 254 || !principalPattern.MatchString(value) || strings.TrimSpace(value) != value {
		return false
	}
	for _, character := range value {
		if unicode.IsSpace(character) || unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func validDescriptor(value ProviderObjectDescriptorV1) bool {
	return value.Generation > 0 && value.Size > 0 && validUTC(value.TimeCreated)
}

func validRecordRef(value RecordRefV1) bool {
	return value.Name != "" && validDescriptor(value.Descriptor) && sha256Pattern.MatchString(value.RecordSHA256)
}

func validHolder(value BootstrapHolderV1) bool {
	return validPrincipal(value.Account) &&
		(value.Impersonated == "" || validPrincipal(value.Impersonated)) &&
		workstationPattern.MatchString(value.WorkstationID) &&
		len(value.Hostname) <= 253 && hostnamePattern.MatchString(value.Hostname) &&
		value.PID >= 1 && value.PID <= 2147483647 &&
		sessionIDPattern.MatchString(value.SessionID) && value.SessionID != strings.Repeat("0", 32)
}

func invalidBootstrapRecord(field string) error {
	return fmt.Errorf("%w: %s", ErrInvalidBootstrapRecord, field)
}
