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
	readback, err := c.observeSubmittedSubnet(ctx, submission, prepared.baseline)
	if err != nil || ctx.Err() != nil || readback.projectNumber != prepared.baseline.projectNumber || !bytes.Equal(readback.parent, prepared.baseline.parent) || readback.observedAt.Before(receivedAt) {
		return fail("readback")
	}
	finished := c.clock().UTC()
	if finished.Before(started) || !finished.Before(prepared.baseline.validUntil) || !finished.Before(readback.validUntil) {
		return fail("deadline")
	}
	if _, _, err := subnetParentAttachmentPath(subnetParentAttachment{submission: submission, proof: readback}, parent, finished); err != nil {
		return fail("attachment")
	}
	review, err := plan.Review(finished)
	if err != nil || review.Validity != "current" || review.DocumentSHA256 == "" {
		return fail("review")
	}
	proof := struct {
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
	}{"DeploymentSubnetVerifiedV1", review.DocumentSHA256, resourceID, target.RequestID, subnetReceiptSHA(preparation), subnetReceiptSHA(response), subnetReceiptSHA(parent.response), readback.projectNumber, submission.operationID, submission.subnetID, readback.route, readback.operation, readback.subnet, readback.parent, dispatchedAt, receivedAt, readback.observedAt, prepared.baseline.validUntil}
	if readback.validUntil.Before(proof.ValidUntil) {
		proof.ValidUntil = readback.validUntil
	}
	raw, err := json.Marshal(proof)
	if err != nil || len(raw) == 0 || len(raw) > 128<<10 {
		return fail("encoding")
	}
	return raw, nil
}
