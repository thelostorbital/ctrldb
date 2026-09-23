// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

type plannedNetworkVerification struct {
	Schema            string               `json:"schema"`
	PlanSHA256        string               `json:"planSha256"`
	RequestID         string               `json:"requestId"`
	PreparationSHA256 string               `json:"preparationSha256"`
	ResponseSHA256    string               `json:"responseSha256"`
	ProjectNumber     string               `json:"projectNumber"`
	OperationID       string               `json:"operationId"`
	NetworkID         string               `json:"networkId"`
	Route             NetworkRouteEvidence `json:"route"`
	Operation         json.RawMessage      `json:"operation"`
	Network           json.RawMessage      `json:"network"`
	DispatchedAt      time.Time            `json:"dispatchedAt"`
	ReceivedAt        time.Time            `json:"receivedAt"`
	ObservedAt        time.Time            `json:"observedAt"`
	ValidUntil        time.Time            `json:"validUntil"`
}

func networkReceiptSHA(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

// Poll only the original global operation by its returned name and numeric ID.
// A RUNNING insert is normal; no list, rediscovery or second insert can replace
// this operation. The caller's original preparation deadline bounds every read.
func (c *ReadClient) waitOriginalNetworkOperation(ctx context.Context, submission networkSubmission, projectNumber string, until time.Time, interval time.Duration) ([]byte, error) {
	fail := func() ([]byte, error) {
		return nil, &ReadError{kind: ReadFailureIdentity, source: "original network operation"}
	}
	if c == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || interval <= 0 || interval > time.Second || projectNumber == "" {
		return fail()
	}
	original, err := parseNetworkSubmission(submission.response, submission.target, submission.dispatchedAt, submission.receivedAt)
	if err != nil || original.operationID != submission.operationID || original.networkID != submission.networkID {
		return fail()
	}
	var first networkSubmissionWire
	if json.Unmarshal(submission.response, &first) != nil {
		return fail()
	}
	previous := c.clock().UTC()
	if previous.Before(submission.receivedAt) || !previous.Before(until) {
		return fail()
	}
	common, _, err := c.readIdentity(ctx, commandContext{account: submission.target.Account, project: submission.target.Project})
	if err != nil || common.projectNumber != projectNumber {
		return fail()
	}
	args := globalArguments(common, "compute", "operations", "describe", submission.operationName, "--global", "--format=json("+submittedNetworkOperationFields+")")
	for {
		now := c.clock().UTC()
		if ctx.Err() != nil || now.Before(previous) || !now.Before(until) {
			return fail()
		}
		previous = now
		raw, err := c.run(ctx, "original network operation", args)
		if err != nil || ctx.Err() != nil {
			return fail()
		}
		now = c.clock().UTC()
		current, err := parseNetworkSubmission(raw, submission.target, submission.dispatchedAt, now)
		var wire networkSubmissionWire
		if err != nil || json.Unmarshal(raw, &wire) != nil || current.operationID != submission.operationID || current.networkID != submission.networkID || !wire.InsertTime.Equal(first.InsertTime) || (!first.StartTime.IsZero() && !wire.StartTime.Equal(first.StartTime)) || (!first.EndTime.IsZero() && !wire.EndTime.Equal(first.EndTime)) || now.Before(previous) || !now.Before(until) {
			return fail()
		}
		previous = now
		if wire.Status == "DONE" {
			if len(raw) == 0 || len(raw) > 128<<10 {
				return fail()
			}
			return bytes.Clone(raw), nil
		}
		if wire.Status != "PENDING" && wire.Status != "RUNNING" {
			return fail()
		}
		delay := interval
		if remaining := until.Sub(now); remaining < delay {
			delay = remaining
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fail()
		case <-timer.C:
		}
	}
}

// Verify only the original submitted operation and its numeric target. The
// preparation is the original live handle, not a reconstructed journal record.
// The result is observation evidence; approval and cleanup custody still need
// independent durable claims under the continuous deployment owner.
func (c *ReadClient) verifyPlannedNetworkSubmission(ctx context.Context, plan provision.Plan, prepared plannedNetworkPreparation, response []byte, dispatchedAt, receivedAt time.Time) ([]byte, error) {
	fail := func(stage string) ([]byte, error) {
		return nil, &ReadError{kind: ReadFailureIdentity, source: "planned network verification " + stage}
	}
	if c == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || dispatchedAt.IsZero() || receivedAt.Before(dispatchedAt) {
		return fail("inputs")
	}
	started := c.clock().UTC()
	if started.Before(receivedAt) || !validNetworkPreparationReceipt(prepared.document, plan, prepared.target, prepared.permissions, started) {
		return fail("preparation")
	}
	var receipt networkPreparationReceipt
	if json.Unmarshal(prepared.document, &receipt) != nil || dispatchedAt.Before(receipt.ObservedAt) || !dispatchedAt.Before(prepared.validUntil) || !prepared.validUntil.Equal(receipt.ValidUntil) {
		return fail("dispatch window")
	}
	submission, err := parseNetworkSubmission(response, prepared.target, dispatchedAt, receivedAt)
	if err != nil {
		return fail("submission")
	}
	workCtx, cancel := context.WithTimeout(ctx, prepared.validUntil.Sub(started))
	defer cancel()
	completed, err := c.waitOriginalNetworkOperation(workCtx, submission, prepared.permissions.projectNumber, prepared.validUntil, time.Second)
	if err != nil {
		return fail("operation")
	}
	// Preserve a completed original operation even when a later network or
	// automatic-route read fails. This forensic record grants no approval,
	// creation custody, cleanup authority or permission to resend the insert.
	partial, encodeErr := json.Marshal(struct {
		Schema         string          `json:"schema"`
		PlanSHA256     string          `json:"planSha256"`
		RequestID      string          `json:"requestId"`
		ResponseSHA256 string          `json:"responseSha256"`
		ProjectNumber  string          `json:"projectNumber"`
		OperationID    string          `json:"operationId"`
		NetworkID      string          `json:"networkId"`
		Operation      json.RawMessage `json:"operation"`
	}{"DeploymentNetworkOperationObservedV1", receipt.PlanSHA256, prepared.target.RequestID, networkReceiptSHA(response), prepared.permissions.projectNumber, submission.operationID, submission.networkID, completed})
	if encodeErr != nil || len(partial) == 0 || len(partial) > 128<<10 {
		return fail("operation evidence")
	}
	readback, err := c.observeSubmittedNetwork(workCtx, submission)
	if err != nil || workCtx.Err() != nil || readback.projectNumber != prepared.permissions.projectNumber || readback.observedAt.Before(receivedAt) || len(readback.routes) != 1 || readback.routes[0].IncarnationID == "" {
		_, failure := fail("readback")
		return partial, failure
	}
	finished := c.clock().UTC()
	if finished.Before(started) || !finished.Before(prepared.validUntil) || !finished.Before(readback.validUntil) || !validNetworkPreparationReceipt(prepared.document, plan, prepared.target, prepared.permissions, finished) {
		_, failure := fail("deadline")
		return partial, failure
	}
	review, err := plan.Review(finished)
	if err != nil || review.Validity != "current" {
		_, failure := fail("review")
		return partial, failure
	}
	until := prepared.validUntil
	if readback.validUntil.Before(until) {
		until = readback.validUntil
	}
	proof := plannedNetworkVerification{"DeploymentNetworkVerifiedV1", review.DocumentSHA256, prepared.target.RequestID, networkReceiptSHA(prepared.document), networkReceiptSHA(response), readback.projectNumber, submission.operationID, submission.networkID, readback.routes[0], bytes.Clone(readback.operation), bytes.Clone(readback.network), dispatchedAt, receivedAt, readback.observedAt, until}
	raw, err := json.Marshal(proof)
	if err != nil || len(raw) == 0 || len(raw) > 128<<10 {
		_, failure := fail("encoding")
		return partial, failure
	}
	return raw, nil
}
