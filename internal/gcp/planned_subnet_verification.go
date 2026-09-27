// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

type plannedSubnetVerification struct {
	Schema             string               `json:"schema"`
	PlanSHA256         string               `json:"planSha256"`
	ResourceID         string               `json:"resourceId"`
	RequestID          string               `json:"requestId"`
	PreparationSHA256  string               `json:"preparationSha256"`
	ResponseSHA256     string               `json:"responseSha256"`
	ParentResponseHash string               `json:"parentResponseSha256"`
	ProjectNumber      string               `json:"projectNumber"`
	OperationID        string               `json:"operationId"`
	SubnetID           string               `json:"subnetId"`
	Route              NetworkRouteEvidence `json:"route"`
	Operation          json.RawMessage      `json:"operation"`
	Subnet             json.RawMessage      `json:"subnet"`
	Parent             json.RawMessage      `json:"parent"`
	DispatchedAt       time.Time            `json:"dispatchedAt"`
	ReceivedAt         time.Time            `json:"receivedAt"`
	ObservedAt         time.Time            `json:"observedAt"`
	ValidUntil         time.Time            `json:"validUntil"`
}

// Verify the one original insert response against its reviewed target and the
// pre-dispatch route baseline. This read-only proof is not creation custody or
// cleanup authority. In particular, a discovered subnet with the right name
// cannot substitute for the original operation and numeric target ID.
func (c *ReadClient) verifyPlannedSubnetSubmission(ctx context.Context, plan provision.Plan, resourceID string, parent networkSubmission, children []subnetParentAttachment, target sdkSubnetInsertTarget, preparation, response []byte, dispatchedAt, receivedAt time.Time) ([]byte, error) {
	fail := func(stage string) ([]byte, error) {
		return nil, &ReadError{kind: ReadFailureIdentity, source: "planned subnet verification " + stage}
	}
	if c == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || receivedAt.Before(dispatchedAt) {
		return fail("inputs")
	}
	started := c.clock().UTC()
	if started.Before(receivedAt) {
		return fail("clock")
	}
	prepared, err := parseSubnetPreparationReceipt(preparation, plan, resourceID, target, parent, children, started)
	if err != nil || !dispatchedAt.Before(prepared.baseline.validUntil) || dispatchedAt.Before(prepared.baseline.observedAt) {
		return fail("preparation")
	}
	submission, err := parseSubnetSubmission(response, target, dispatchedAt, receivedAt)
	if err != nil {
		return fail("submission")
	}
	workCtx, cancel := context.WithTimeout(ctx, prepared.baseline.validUntil.Sub(started))
	defer cancel()
	completed, err := c.waitOriginalSubnetOperation(workCtx, submission, prepared.baseline.projectNumber, prepared.baseline.validUntil, time.Second)
	if err != nil {
		return fail("operation")
	}
	initialReview, err := plan.Review(started)
	if err != nil || initialReview.Validity != "current" {
		return fail("review")
	}
	// A completed original operation must survive a later subnet, parent or
	// automatic-route read failure. This record has no approval or custody.
	partial, encodeErr := json.Marshal(struct {
		Schema         string          `json:"schema"`
		PlanSHA256     string          `json:"planSha256"`
		ResourceID     string          `json:"resourceId"`
		RequestID      string          `json:"requestId"`
		ResponseSHA256 string          `json:"responseSha256"`
		ProjectNumber  string          `json:"projectNumber"`
		OperationID    string          `json:"operationId"`
		SubnetID       string          `json:"subnetId"`
		Operation      json.RawMessage `json:"operation"`
	}{"DeploymentSubnetOperationObservedV1", initialReview.DocumentSHA256, resourceID, target.RequestID, subnetReceiptSHA(response), prepared.baseline.projectNumber, submission.operationID, submission.subnetID, completed})
	if encodeErr != nil || len(partial) == 0 || len(partial) > 128<<10 {
		return fail("operation evidence")
	}
	readback, err := c.observeSubmittedSubnet(workCtx, submission, prepared.baseline)
	if err != nil || workCtx.Err() != nil || readback.projectNumber != prepared.baseline.projectNumber || !bytes.Equal(readback.parent, prepared.baseline.parent) || readback.observedAt.Before(receivedAt) {
		_, failure := fail("readback")
		return partial, failure
	}
	finished := c.clock().UTC()
	if finished.Before(started) || !finished.Before(prepared.baseline.validUntil) || !finished.Before(readback.validUntil) {
		_, failure := fail("deadline")
		return partial, failure
	}
	if _, _, err := subnetParentAttachmentPath(subnetParentAttachment{submission: submission, proof: readback}, parent, finished); err != nil {
		_, failure := fail("attachment")
		return partial, failure
	}
	review, err := plan.Review(finished)
	if err != nil || review.Validity != "current" || review.DocumentSHA256 == "" {
		_, failure := fail("review")
		return partial, failure
	}
	proof := plannedSubnetVerification{"DeploymentSubnetVerifiedV1", review.DocumentSHA256, resourceID, target.RequestID, subnetReceiptSHA(preparation), subnetReceiptSHA(response), subnetReceiptSHA(parent.response), readback.projectNumber, submission.operationID, submission.subnetID, readback.route, readback.operation, readback.subnet, readback.parent, dispatchedAt, receivedAt, readback.observedAt, prepared.baseline.validUntil}
	if readback.validUntil.Before(proof.ValidUntil) {
		proof.ValidUntil = readback.validUntil
	}
	raw, err := json.Marshal(proof)
	if err != nil || len(raw) == 0 || len(raw) > 128<<10 {
		_, failure := fail("encoding")
		return partial, failure
	}
	return raw, nil
}
