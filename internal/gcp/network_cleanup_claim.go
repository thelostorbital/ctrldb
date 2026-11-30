// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

// NetworkCleanupResult distinguishes provider evidence, durable outcome, and
// verified absence. Neither an operation receipt nor a result reference alone
// means cleanup completed.
type NetworkCleanupResult struct {
	ProviderID     string
	IncarnationID  string
	Deletion       *NetworkDeletionEvidence
	SubmissionRef  control.RecordRefV1
	ResultRef      control.RecordRefV1
	VerifiedAbsent bool
}

// CompensateNetworkClaim is the durable network, firewall and subnet deletion entrance. Plain
// creation structs and CompensateStep cannot confer deletion capability. The
// control store must first verify the original immutable creation records and
// persist an exact cleanup intent under current continuous lock ownership.
func (client *NetworkClient) CompensateNetworkClaim(ctx context.Context, claim *control.NetworkCleanupClaim, target NetworkTarget) (NetworkCleanupResult, error) {
	if ctx == nil || client == nil || client.googleIdentity == nil {
		return NetworkCleanupResult{}, networkError(NetworkFailureInvalid, "cleanup client")
	}
	record, err := claim.Record()
	if err != nil {
		return NetworkCleanupResult{}, networkError(NetworkFailureAuthorization, "cleanup claim")
	}
	compiled, err := claim.Plan()
	if err != nil {
		return NetworkCleanupResult{}, networkError(NetworkFailureAuthorization, "cleanup plan")
	}
	var intent bootstrap.StepIntent
	for _, candidate := range compiled.Intents() {
		if candidate.StepID == record.Authorization.StepID {
			intent = candidate
			break
		}
	}
	if (intent.Kind != bootstrap.IntentNetwork && intent.Kind != bootstrap.IntentFirewall && intent.Kind != bootstrap.IntentSubnet) || intent.Compensation == "" {
		return NetworkCleanupResult{}, networkError(NetworkFailureIntent, "cleanup intent")
	}
	var resources []bootstrap.DesiredResource
	for _, resource := range compiled.DesiredResources() {
		for _, id := range intent.ResourceIDs {
			if resource.ID == id {
				resources = append(resources, resource)
			}
		}
	}
	auth := record.Authorization
	deadline, err := bootstrap.ClaimEvidenceDeadline(compiled, auth.StepID, auth.PermissionEvidence, auth.ObservedAt, auth.ObservationValidUntil, auth.Approval.ValidUntil, client.clock().UTC())
	if err != nil {
		return NetworkCleanupResult{}, networkError(NetworkFailureAuthorization, "cleanup evidence deadline")
	}
	authorization := NetworkMutationAuthorization{PlanDocumentSHA256: auth.PlanDocumentSHA256, PlanV1Hash: auth.PlanV1Hash,
		EnvelopeBindingSHA256: auth.EnvelopeBindingSHA256, OperationID: auth.OperationID, StepID: auth.StepID, Attempt: auth.Attempt,
		ClaimGeneration: record.CreationClaim.Descriptor.Generation, ExecutingIdentity: auth.ExecutingIdentity,
		ObservationRevision: auth.ObservationRevision, ObservedAt: auth.ObservedAt, ValidUntil: auth.ObservationValidUntil,
		AuthorizationValidUntil: earliestVerifiedClaimDeadline(deadline, record.CompensationEvidence.ValidUntil), Now: client.clock().UTC()}
	expected, err := client.admit(authorization, intent, resources, target)
	if err != nil {
		return NetworkCleanupResult{}, err
	}
	var selected *expectedNetworkResource
	for i := range expected {
		if expected[i].resource.ID == record.Resource.ResourceID {
			selected = &expected[i]
		}
	}
	if selected == nil {
		return NetworkCleanupResult{}, networkError(NetworkFailureTarget, "cleanup resource")
	}
	creation := record.Resource.NetworkCreation
	proof := &NetworkCreationEvidence{IncarnationID: creation.IncarnationID, CreationTime: creation.CreationTime,
		OperationID: creation.OperationID, OperationName: creation.OperationName, InsertTime: creation.InsertTime, EndTime: creation.EndTime}
	for _, route := range creation.Routes {
		proof.Routes = append(proof.Routes, NetworkRouteEvidence{IncarnationID: route.IncarnationID, Name: route.Name, ProviderID: route.ProviderID, CreationTime: route.CreationTime})
	}
	resource := selected.resource
	item := compensableNetworkResource{expected: *selected, record: NetworkCreatedResource{OperationID: auth.OperationID, StepID: auth.StepID,
		Attempt: auth.Attempt, ResourceID: resource.ID, Kind: resource.Kind, Name: resource.Name, Project: resource.Project,
		Location: resource.Location, ProviderID: resource.ProviderID, IncarnationID: proof.IncarnationID, CreationEvidence: proof}}
	stepContext, cancel := context.WithTimeout(ctx, stepTimeout(intent))
	defer cancel()
	dispatched := false
	authorize := func() error {
		if err := client.validateNetworkAuthorization(authorization, intent, target.Preflight); err != nil {
			return err
		}
		if err := claim.BeginDispatch(stepContext, client.clock().UTC()); err != nil {
			return networkError(NetworkFailureAuthorization, "cleanup dispatch claim")
		}
		dispatched = true
		// Lock readback can consume the remaining observation window.
		if err := client.validateNetworkAuthorization(authorization, intent, target.Preflight); err != nil {
			return err
		}
		return nil
	}
	var receipt *NetworkDeletionEvidence
	var deleteErr error
	var submissionRef control.RecordRefV1
	if resource.Kind == bootstrap.ResourceNetwork || resource.Kind == bootstrap.ResourceSubnetwork {
		recordSubmission := func(submission control.NetworkCleanupSubmission) error {
			evidenceContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer cancel()
			var err error
			submissionRef, err = claim.RecordSubmission(evidenceContext, submission, client.clock().UTC())
			return err
		}
		if resource.Kind == bootstrap.ResourceNetwork {
			receipt, deleteErr = client.deleteClaimedNetworkByID(stepContext, item, record.RequestID, authorize, recordSubmission)
		} else {
			receipt, deleteErr = client.deleteClaimedSubnetByID(stepContext, item, record.RequestID, authorize, recordSubmission)
		}
	} else {
		receipt, deleteErr = client.deleteRecordedNetwork(stepContext, item, authorize)
	}
	result := NetworkCleanupResult{ProviderID: resource.ProviderID, IncarnationID: proof.IncarnationID, Deletion: receipt, SubmissionRef: submissionRef}
	if !dispatched {
		return result, deleteErr
	}
	outcome := control.NetworkCleanupOutcome{VerifiedAbsent: deleteErr == nil}
	if receipt != nil {
		outcome.OperationID, outcome.OperationName = receipt.OperationID, receipt.OperationName
		outcome.InsertTime, outcome.EndTime = &receipt.InsertTime, &receipt.EndTime
	}
	// Cancellation cannot erase the original intent or suppress the attempt to
	// record uncertainty. This context permits evidence writes only, no retry.
	evidenceContext, evidenceCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer evidenceCancel()
	result.ResultRef, err = claim.RecordOutcome(evidenceContext, outcome, client.clock().UTC())
	if err != nil {
		mutation := domain.MutationUnknown
		if receipt != nil {
			mutation = domain.MutationOccurred
		}
		return result, networkMutationError(NetworkFailureUnverified, "cleanup outcome not durably verified", mutation)
	}
	result.VerifiedAbsent = deleteErr == nil
	return result, deleteErr
}
