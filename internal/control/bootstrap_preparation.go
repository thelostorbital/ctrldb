// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

const BootstrapConfirmationSchemaV1 = "ctrldb.ctrlboard.dev/bootstrap-confirmation/v1"
const MaxBootstrapConfirmationV1Bytes = 65536

// BootstrapConfirmationV1 is a detached local acknowledgement of the exact
// envelope. It is not a credential, provider capability, or replacement for
// immediate execution revalidation. No current live executor consumes it.
type BootstrapConfirmationV1 struct {
	Schema             string    `json:"schema"`
	Project            string    `json:"project"`
	Environment        string    `json:"environment"`
	OperationID        string    `json:"operationId"`
	PlanID             string    `json:"planId"`
	PlanDocumentSHA256 string    `json:"planDocumentSha256"`
	EnvelopeSHA256     string    `json:"envelopeSha256"`
	ConfirmedBy        string    `json:"confirmedBy"`
	ConfirmedAt        time.Time `json:"confirmedAt"`
	ValidUntil         time.Time `json:"validUntil"`
	RecordSHA256       string    `json:"recordSha256"`
}

// PrepareBootstrapEnvelopeV2 records explicit approval of an already reviewed
// plan, then seals sequence 1 and the envelope locally. It has no storage or
// provider port and cannot perform cloud work. The caller supplies a new
// operation ID once; subsequent review/confirmation must use these exact bytes.
func PrepareBootstrapEnvelopeV2(plan bootstrap.CompiledPlan, operationID, account, project, approvedDocumentSHA256 string, now time.Time) (BootstrapEnvelopeV2, error) {
	if account != plan.Plan().Principal || project != plan.Plan().ProjectID ||
		approvedDocumentSHA256 != plan.DocumentHash() || !sha256Pattern.MatchString(approvedDocumentSHA256) {
		return BootstrapEnvelopeV2{}, invalidBootstrapRecord("explicit plan approval binding")
	}
	deadline, err := preparationWindow(plan, now)
	if err != nil {
		return BootstrapEnvelopeV2{}, err
	}
	// The initial evidence must be fresh when approval is sealed. A staged
	// plan's approval lasts only to its reviewed expiry; each dispatch requires
	// independently renewed observations and exact permission proof.
	if plan.RequiresStepPermissionEvidence() {
		deadline = plan.Plan().ExpiresAt
	}
	approval, err := NewBootstrapApprovalProofV2(plan, operationID, account, now, deadline)
	if err != nil {
		return BootstrapEnvelopeV2{}, err
	}
	lifecycle := domain.BootstrapLifecycleLocalSealed
	journal := domain.JournalEntry{
		Schema: domain.JournalSchemaV1, OperationID: operationID, PlanID: plan.Plan().PlanID,
		ContractHash: plan.ExecutionContract().Digest(), Sequence: 1, Kind: domain.JournalEntryTransition,
		RecordedAt: now, OperationState: domain.OperationDiscover, BootstrapLifecycle: &lifecycle,
	}
	return NewBootstrapEnvelopeV2(plan, operationID, approval, journal, now)
}

// ValidateBootstrapPreparationV2 verifies integrity without resealing and
// rejects expiry or clock regression. Reads for historical review may parse
// an expired envelope, but preparation and confirmation may not use it.
func ValidateBootstrapPreparationV2(envelope BootstrapEnvelopeV2, now time.Time) error {
	encoded, err := json.Marshal(envelope)
	if err != nil {
		return invalidBootstrapRecord("prepared envelope encoding")
	}
	if _, err := ParseBootstrapEnvelopeV2(encoded); err != nil {
		return err
	}
	plan, err := bootstrap.ParseCompiledPlan(envelope.Plan)
	if err != nil {
		return err
	}
	if _, err := preparationWindow(plan, now); err != nil {
		return err
	}
	if now.Before(envelope.SealedAt) || !now.Before(envelope.Approval.ValidUntil) {
		return invalidBootstrapRecord("prepared envelope validity window")
	}
	return nil
}

func preparationWindow(plan bootstrap.CompiledPlan, now time.Time) (time.Time, error) {
	if _, err := plan.CanonicalJSON(); err != nil {
		return time.Time{}, invalidBootstrapRecord("prepared plan")
	}
	binding, permission, pricing := plan.Binding(), plan.PermissionEvidence(), plan.Pricing()
	deadline := earliestTime(plan.Plan().ExpiresAt, binding.ValidUntil, permission.ValidUntil, pricing.ValidUntil)
	if !validUTC(now) || now.Before(plan.Plan().CreatedAt) || now.Before(binding.ObservedAt) ||
		now.Before(permission.ObservedAt) || now.Before(pricing.ObservedAt) || !now.Before(deadline) {
		return time.Time{}, invalidBootstrapRecord("preparation evidence expired or clock regressed; create a fresh plan")
	}
	return deadline, nil
}

func NewBootstrapConfirmationV1(envelope BootstrapEnvelopeV2, account, project, approvedEnvelopeSHA256 string, now time.Time) (BootstrapConfirmationV1, error) {
	if err := ValidateBootstrapPreparationV2(envelope, now); err != nil {
		return BootstrapConfirmationV1{}, err
	}
	if account != envelope.ApprovingHuman || project != envelope.Project || approvedEnvelopeSHA256 != envelope.EnvelopeSHA256 {
		return BootstrapConfirmationV1{}, invalidBootstrapRecord("explicit envelope confirmation binding")
	}
	plan, err := bootstrap.ParseCompiledPlan(envelope.Plan)
	if err != nil {
		return BootstrapConfirmationV1{}, err
	}
	deadline, err := preparationWindow(plan, now)
	if err != nil {
		return BootstrapConfirmationV1{}, err
	}
	value := BootstrapConfirmationV1{
		Schema: BootstrapConfirmationSchemaV1, Project: envelope.Project, Environment: envelope.Environment,
		OperationID: envelope.OperationID, PlanID: envelope.PlanID, PlanDocumentSHA256: envelope.PlanDocumentSHA256,
		EnvelopeSHA256: envelope.EnvelopeSHA256, ConfirmedBy: account, ConfirmedAt: now,
		ValidUntil: earliestTime(deadline, envelope.Approval.ValidUntil),
	}
	_, err = sealBootstrapRecord(&value)
	return value, err
}

func ParseBootstrapConfirmationV1(encoded []byte) (BootstrapConfirmationV1, error) {
	value, err := parseBootstrapRecord(encoded, &BootstrapConfirmationV1{})
	if err != nil {
		return BootstrapConfirmationV1{}, err
	}
	return *value, nil
}

// ValidateBootstrapConfirmationV1 binds the detached record to the unchanged
// envelope and current time. Valid records cannot be transferred to another
// operation, extended past any evidence deadline, or accepted before issuance.
func ValidateBootstrapConfirmationV1(value BootstrapConfirmationV1, envelope BootstrapEnvelopeV2, now time.Time) error {
	encoded, err := json.Marshal(value)
	if err != nil {
		return invalidBootstrapRecord("confirmation encoding")
	}
	if _, err := ParseBootstrapConfirmationV1(encoded); err != nil {
		return err
	}
	expected, err := NewBootstrapConfirmationV1(envelope, value.ConfirmedBy, value.Project, value.EnvelopeSHA256, value.ConfirmedAt)
	if err != nil || expected != value || now.Before(value.ConfirmedAt) || !now.Before(value.ValidUntil) {
		return invalidBootstrapRecord("confirmation envelope or time binding")
	}
	return ValidateBootstrapPreparationV2(envelope, now)
}

func (value *BootstrapConfirmationV1) maximumBytes() int   { return MaxBootstrapConfirmationV1Bytes }
func (value *BootstrapConfirmationV1) hashValue() string   { return value.RecordSHA256 }
func (value *BootstrapConfirmationV1) setHash(hash string) { value.RecordSHA256 = hash }
func (value *BootstrapConfirmationV1) validateCore() error {
	if value.Schema != BootstrapConfirmationSchemaV1 ||
		!validProtocolIdentity(value.Project, value.Environment, value.OperationID, value.PlanID) ||
		!sha256Pattern.MatchString(value.PlanDocumentSHA256) || !sha256Pattern.MatchString(value.EnvelopeSHA256) ||
		!validPrincipal(value.ConfirmedBy) || !validUTC(value.ConfirmedAt) || !validUTC(value.ValidUntil) ||
		!value.ConfirmedAt.Before(value.ValidUntil) {
		return invalidBootstrapRecord("confirmation")
	}
	return nil
}
