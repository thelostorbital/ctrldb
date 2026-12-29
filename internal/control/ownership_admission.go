// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import "encoding/json"

// validateOwnershipAdmission checks the supplied seals instead of silently
// resealing caller-edited records. Parsing also detaches all mutable slices
// before the actor takes ownership of the admitted documents.
func validateOwnershipAdmission(options *OwnershipManagerOptions) error {
	if options.Context.Err() != nil {
		return options.Context.Err()
	}
	envelopeJSON, err := json.Marshal(options.Envelope)
	if err != nil {
		return invalidBootstrapRecord("ownership envelope encoding")
	}
	envelope, err := ParseBootstrapEnvelopeV2(envelopeJSON)
	if err != nil {
		return err
	}
	ownerJSON, err := json.Marshal(options.Owner)
	if err != nil {
		return invalidBootstrapRecord("ownership owner encoding")
	}
	owner, err := ParseBootstrapOwnerV1(ownerJSON)
	if err != nil {
		return err
	}
	ownerName, err := BootstrapOwnerObjectName(envelope.Environment, envelope.OperationID, owner.Epoch)
	if err != nil {
		return err
	}
	approvalName, err := BootstrapApprovalObjectName(envelope.Environment, envelope.OperationID)
	if err != nil {
		return err
	}
	if options.OwnerRef.Name != ownerName.String() ||
		owner.WorkflowID != envelope.WorkflowID || owner.PlanID != envelope.PlanID ||
		owner.PlanV1Hash != envelope.PlanV1Hash || owner.PlanDocumentSHA256 != envelope.PlanDocumentSHA256 ||
		owner.ContractHash != envelope.ContractHash || owner.EnvelopeBindingSHA256 != envelope.EnvelopeBindingSHA256 ||
		owner.AuthorizationRef.Name != approvalName.String() || owner.AuthorizationRef.RecordSHA256 != envelope.Approval.RecordSHA256 {
		return invalidBootstrapRecord("ownership admission lineage")
	}
	now := options.Clock().UTC()
	if now.Before(envelope.Approval.ApprovedAt) || !now.Before(envelope.Approval.ValidUntil) {
		return ErrEnvelopeExpired
	}
	options.Envelope, options.Owner = envelope, owner
	return nil
}
