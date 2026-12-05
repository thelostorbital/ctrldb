// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"errors"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

var errVerifiedClaim = errors.New("verified bootstrap claim rejected")

type verifiedClaimExecution struct {
	intent     bootstrap.StepIntent
	resources  []bootstrap.DesiredResource
	desired    bootstrap.HarnessDesiredState
	validUntil time.Time
}

// bindVerifiedClaim repeats the trust-boundary checks at the provider edge.
// The caller supplies only the provider-verified claim and sealed envelope;
// intent, desired resources, and the effective deadline are derived from
// those immutable records rather than restated by a lifecycle adapter.
func bindVerifiedClaim(
	claim control.VerifiedPhaseClaim,
	envelope control.BootstrapEnvelopeV2,
	account string,
) (verifiedClaimExecution, error) {
	if claim.Ref.Descriptor.Generation == 0 ||
		!claim.Ref.Descriptor.ObjectDescriptor().MatchesContent(claim.Bytes) ||
		claim.Ref.RecordSHA256 != claim.Record.RecordSHA256 {
		return verifiedClaimExecution{}, errVerifiedClaim
	}
	parsed, parseErr := control.ParseBootstrapPhaseClaimV1(claim.Bytes)
	_, recordBytes, recordErr := control.SealBootstrapPhaseClaimV1(claim.Record)
	if parseErr != nil || recordErr != nil || !bytes.Equal(recordBytes, claim.Bytes) ||
		parsed.RecordSHA256 != claim.Record.RecordSHA256 {
		return verifiedClaimExecution{}, errVerifiedClaim
	}
	if _, _, err := control.VerifyBootstrapEnvelopeV2(envelope); err != nil ||
		claim.Record.Project != envelope.Project ||
		claim.Record.Environment != envelope.Environment ||
		claim.Record.WorkflowID != envelope.WorkflowID ||
		claim.Record.OperationID != envelope.OperationID ||
		claim.Record.PlanID != envelope.PlanID ||
		claim.Record.PlanV1Hash != envelope.PlanV1Hash ||
		claim.Record.PlanDocumentSHA256 != envelope.PlanDocumentSHA256 ||
		claim.Record.ContractHash != envelope.ContractHash ||
		claim.Record.EnvelopeSHA256 != envelope.EnvelopeSHA256 ||
		claim.Record.EnvelopeBindingSHA256 != envelope.EnvelopeBindingSHA256 ||
		claim.Record.Approval != envelope.Approval || account != envelope.ApprovingHuman {
		return verifiedClaimExecution{}, errVerifiedClaim
	}
	claimName, err := control.BootstrapClaimObjectName(
		envelope.Environment,
		envelope.OperationID,
		claim.Record.StepID,
		claim.Record.Attempt,
	)
	if err != nil || claim.Ref.Name != claimName.String() {
		return verifiedClaimExecution{}, errVerifiedClaim
	}
	plan, err := bootstrap.ParseCompiledPlan(envelope.Plan)
	if err != nil {
		return verifiedClaimExecution{}, errVerifiedClaim
	}
	var intent bootstrap.StepIntent
	found := false
	for _, candidate := range plan.Intents() {
		if candidate.StepID == claim.Record.StepID {
			intent, found = candidate, true
			break
		}
	}
	if !found || intent.Kind != claim.Record.Phase ||
		intent.ExecutingIdentity != claim.Record.ExecutingIdentity ||
		len(intent.ResourceIDs) != len(claim.Record.Resources) {
		return verifiedClaimExecution{}, errVerifiedClaim
	}
	byID := make(map[string]bootstrap.DesiredResource, len(plan.DesiredResources()))
	for _, resource := range plan.DesiredResources() {
		byID[resource.ID] = resource
	}
	resources := make([]bootstrap.DesiredResource, len(intent.ResourceIDs))
	for index, resourceID := range intent.ResourceIDs {
		resource, ok := byID[resourceID]
		observed := claim.Record.Resources[index]
		if !ok || observed.ResourceID != resource.ID || observed.Kind != resource.Kind ||
			observed.Name != resource.Name || observed.Project != resource.Project ||
			observed.Location != resource.Location || observed.ProviderID != resource.ProviderID ||
			observed.ParentProviderID != resource.ParentProviderID || observed.Permanence != resource.Permanence ||
			observed.DesiredStateFingerprint != resource.DesiredStateFingerprint {
			return verifiedClaimExecution{}, errVerifiedClaim
		}
		resources[index] = resource
	}
	deadline, err := bootstrap.ClaimEvidenceDeadline(plan, claim.Record.StepID, claim.Record.PermissionEvidence, claim.Record.ObservedAt, claim.Record.ObservationValidUntil, claim.Record.Approval.ValidUntil, claim.Record.ClaimedAt)
	if err != nil {
		return verifiedClaimExecution{}, errVerifiedClaim
	}
	return verifiedClaimExecution{intent: intent, resources: resources, desired: plan.DesiredState(), validUntil: deadline}, nil
}

func earliestVerifiedClaimDeadline(values ...time.Time) time.Time {
	result := values[0]
	for _, value := range values[1:] {
		if value.Before(result) {
			result = value
		}
	}
	return result
}
