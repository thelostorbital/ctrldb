// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

type deploymentNetworkJournal struct {
	Schema                                 string
	Scope                                  control.DeploymentOwnershipScope
	Intent, Result, Verification, Verified json.RawMessage
}
type deploymentNetworkIntent struct {
	Schema                        string
	Scope                         control.DeploymentOwnershipScope
	Request                       provision.NetworkCreationRequest
	RequestID                     string
	DispatchedAt, AuthorizedUntil time.Time
	Ownership                     json.RawMessage
	Preparation                   []byte
}
type deploymentNetworkResult struct {
	Schema, RequestID  string
	Response           []byte
	TransportSucceeded bool
	ReceivedAt         time.Time
}
type deploymentNetworkVerificationAttempt struct {
	Schema, RequestID string
	Evidence          []byte
	Succeeded         bool
	ObservedAt        time.Time
}
type deploymentNetworkVerified struct {
	Schema, RequestID string
	Proof, Ownership  json.RawMessage
}

func canonicalDeploymentRecord(raw []byte, out any) bool {
	if len(raw) == 0 || len(raw) > 2<<20 || decodeProviderJSON(raw, out, false) != nil {
		return false
	}
	encoded, err := json.Marshal(out)
	return err == nil && bytes.Equal(raw, encoded)
}

// This parser checks lineage, never approval or custody. Only the sealed
// controller handoff may supply its input to the provider preparation entry.
// Historical verification can expire: a separate fresh provider read is required.
func networkParentFromCreation(raw []byte, plan provision.Plan, scope control.DeploymentOwnershipScope, at time.Time) (networkSubmission, plannedNetworkVerification, error) {
	fail := func() (networkSubmission, plannedNetworkVerification, error) {
		return networkSubmission{}, plannedNetworkVerification{}, errSubnetInsert
	}
	review, err := plan.Review(at)
	if err != nil || review.Validity != "current" || scope.Account != review.Account || scope.Project != review.Project || scope.Environment != review.Environment || scope.PlanSHA256 != review.DocumentSHA256 || scope.OperationID == "" || scope.EnvelopeSHA256 == "" {
		return fail()
	}
	var journal deploymentNetworkJournal
	var intent deploymentNetworkIntent
	var result deploymentNetworkResult
	var attempt deploymentNetworkVerificationAttempt
	var verified deploymentNetworkVerified
	if !canonicalDeploymentRecord(raw, &journal) || journal.Schema != "DeploymentNetworkCreationEvidenceV1" || journal.Scope != scope ||
		!canonicalDeploymentRecord(journal.Intent, &intent) || intent.Schema != "DeploymentNetworkIntentV1" || intent.Scope != scope ||
		!canonicalDeploymentRecord(journal.Result, &result) || result.Schema != "DeploymentNetworkResultV1" || !result.TransportSucceeded ||
		!canonicalDeploymentRecord(journal.Verification, &attempt) || attempt.Schema != "DeploymentNetworkVerificationAttemptV1" || !attempt.Succeeded ||
		!canonicalDeploymentRecord(journal.Verified, &verified) || verified.Schema != "DeploymentNetworkVerifiedV1" ||
		intent.RequestID != result.RequestID || intent.RequestID != attempt.RequestID || intent.RequestID != verified.RequestID ||
		!bytes.Equal(attempt.Evidence, verified.Proof) || len(intent.Ownership) == 0 || len(verified.Ownership) == 0 {
		return fail()
	}
	requests, err := plan.NetworkRequests(at)
	if err != nil {
		return fail()
	}
	matched := false
	for _, request := range requests {
		if request.ResourceID == "network" {
			a, _ := json.Marshal(request)
			b, _ := json.Marshal(intent.Request)
			matched = bytes.Equal(a, b)
		}
	}
	target, _, err := networkTargetFromPlan(plan, intent.RequestID, at)
	if err != nil || !matched {
		return fail()
	}
	var preparation networkPreparationReceipt
	var proof plannedNetworkVerification
	if !canonicalDeploymentRecord(intent.Preparation, &preparation) || preparation.Schema != "DeploymentNetworkPreparationV1" || preparation.PlanSHA256 != scope.PlanSHA256 ||
		!canonicalDeploymentRecord(verified.Proof, &proof) || proof.Schema != "DeploymentNetworkVerifiedV1" || proof.PlanSHA256 != scope.PlanSHA256 || proof.RequestID != intent.RequestID ||
		proof.PreparationSHA256 != networkReceiptSHA(intent.Preparation) || proof.ResponseSHA256 != networkReceiptSHA(result.Response) ||
		!proof.DispatchedAt.Equal(intent.DispatchedAt) || !proof.ReceivedAt.Equal(result.ReceivedAt) || proof.ProjectNumber == "" {
		return fail()
	}
	expectedTarget, _ := json.Marshal(target)
	actualTarget, _ := json.Marshal(preparation.Target)
	if !bytes.Equal(expectedTarget, actualTarget) || preparation.ObservedAt.Before(review.CreatedAt) || intent.DispatchedAt.Before(preparation.ObservedAt) ||
		!intent.DispatchedAt.Before(intent.AuthorizedUntil) || intent.AuthorizedUntil.After(preparation.ValidUntil) || preparation.ValidUntil.After(review.ExpiresAt) ||
		result.ReceivedAt.Before(intent.DispatchedAt) || proof.ObservedAt.Before(result.ReceivedAt) || attempt.ObservedAt.Before(proof.ObservedAt) ||
		attempt.ObservedAt.After(at) || !attempt.ObservedAt.Before(proof.ValidUntil) || proof.ValidUntil.After(intent.AuthorizedUntil) {
		return fail()
	}
	parent, err := parseNetworkSubmission(result.Response, target, intent.DispatchedAt, result.ReceivedAt)
	if err != nil || parent.networkID != proof.NetworkID || parent.operationID != proof.OperationID {
		return fail()
	}
	// The verifier records the exact typed operation, including error:null.
	// Accept that internal encoding only, then validate the provider shape.
	var operation networkSubmissionWire
	if !canonicalDeploymentRecord(proof.Operation, &operation) || !bytes.Equal(operation.Error, []byte("null")) {
		return fail()
	}
	providerOperation := bytes.Replace(proof.Operation, []byte(`"error":null,`), nil, 1)
	op, err := completedParentOperation(providerOperation, parent, proof.ObservedAt)
	if err != nil {
		return fail()
	}
	network, err := matchSubmittedNetwork(proof.Network, parent, op)
	if err != nil || !bytes.Equal(network, proof.Network) || !validNetworkID(proof.Route.IncarnationID) || proof.Route.Name == "" ||
		proof.Route.ProviderID != "projects/"+scope.Project+"/global/routes/"+proof.Route.Name || proof.Route.CreationTime.Before(parent.dispatchedAt) || proof.Route.CreationTime.After(op.EndTime) {
		return fail()
	}
	return parent, proof, nil
}

// The main subnet requires sealed original creation records, not a resource
// listing or imported journal. Fresh IAM, absence and numeric parent reads are
// still mandatory; the original automatic route must survive unchanged.
func (c *ReadClient) observeDeploymentSubnetPreparation(ctx context.Context, plan provision.Plan, scope control.DeploymentOwnershipScope, evidence control.DeploymentNetworkCreationEvidence, requestID string, until time.Time) (sdkSubnetInsertTarget, subnetPreparation, error) {
	fail := func() (sdkSubnetInsertTarget, subnetPreparation, error) {
		return sdkSubnetInsertTarget{}, subnetPreparation{}, errSubnetInsert
	}
	if c == nil || c.clock == nil || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	parent, original, err := networkParentFromCreation(evidence.JSON(), plan, scope, c.clock().UTC())
	if err != nil {
		return fail()
	}
	target, prepared, err := c.observePlannedSubnetPreparation(ctx, plan, "subnet", parent, nil, requestID, until)
	if err != nil || ctx.Err() != nil || !subnetPreparationMatchesCreation(target, prepared, parent, original, c.clock().UTC()) {
		return fail()
	}
	return target, prepared, nil
}

func subnetPreparationMatchesCreation(target sdkSubnetInsertTarget, prepared subnetPreparation, parent networkSubmission, original plannedNetworkVerification, at time.Time) bool {
	if prepared.baseline.projectNumber != original.ProjectNumber || !bytes.Equal(prepared.parentBefore.network, original.Network) || !bytes.Equal(prepared.parentBefore.operation, original.Operation) {
		return false
	}
	var op networkSubmissionWire
	if json.Unmarshal(original.Operation, &op) != nil {
		return false
	}
	routes, err := parseAutomaticNetworkRoutes(prepared.baseline.routes, parent.target.Project, "projects/"+parent.target.Project+"/global/networks/"+parent.networkName, parent.dispatchedAt, op.EndTime)
	return err == nil && len(routes) == 1 && routes[0] == original.Route && prepared.validFor(target, at)
}
