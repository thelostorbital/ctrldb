// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"time"
)

// readCleanupProjectIdentity binds the account and project to the
// authoritative project number through the official-client identity. The
// numeric cleanup readers run inside the NetworkClient, which selects only
// the ADC file and has no SDK runtime to discover.
func (c *ReadClient) readCleanupProjectIdentity(ctx context.Context, common commandContext) (commandContext, error) {
	if c == nil || c.googleIdentity == nil || ctx == nil || ctx.Err() != nil {
		return commandContext{}, &ReadError{kind: ReadFailureIdentity, source: "cleanup project identity"}
	}
	identity, err := c.googleIdentity.Read(ctx, googleIdentityTarget{Account: common.account, Project: common.project})
	if err != nil || identity.Project != common.project || !validNetworkID(identity.ProjectNumber) || ctx.Err() != nil {
		return commandContext{}, &ReadError{kind: ReadFailureIdentity, source: "cleanup project identity"}
	}
	common.projectNumber = identity.ProjectNumber
	return common, nil
}

// waitOriginalNetworkDeletionOperation observes only the operation returned
// directly by the numeric-ID DELETE. It neither repeats deletion nor searches
// for another operation. DONE is not proof that network or route inventories
// are empty; a separate readback must establish that before terminal cleanup.
func (c *ReadClient) waitOriginalNetworkDeletionOperation(ctx context.Context, submission networkDeletionSubmission, projectNumber string, until time.Time, interval time.Duration) ([]byte, error) {
	fail := func() ([]byte, error) {
		return nil, &ReadError{kind: ReadFailureIdentity, source: "original numeric network deletion operation"}
	}
	if c == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || interval <= 0 || interval > time.Second || !validNetworkID(projectNumber) || until.After(submission.receivedAt.Add(15*time.Minute)) {
		return fail()
	}
	original, err := parseNetworkDeletionSubmission(submission.response, submission.target, submission.dispatchedAt, submission.receivedAt)
	if err != nil || original.operationID != submission.operationID || original.operationName != submission.operationName {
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
	common, err := c.readCleanupProjectIdentity(ctx, commandContext{account: submission.target.Account, project: submission.target.Project})
	if err != nil || common.projectNumber != projectNumber {
		return fail()
	}
	for {
		now := c.clock().UTC()
		if ctx.Err() != nil || now.Before(previous) || !now.Before(until) {
			return fail()
		}
		previous = now
		raw, err := c.readGlobalOperation(ctx, common, submission.operationName)
		if err != nil || ctx.Err() != nil {
			return fail()
		}
		now = c.clock().UTC()
		current, err := parseNetworkDeletionSubmission(raw, submission.target, submission.dispatchedAt, now)
		var observed networkSubmissionWire
		if err != nil || json.Unmarshal(raw, &observed) != nil || current.operationID != submission.operationID || current.operationName != submission.operationName || !observed.InsertTime.Equal(first.InsertTime) || (!first.StartTime.IsZero() && !observed.StartTime.Equal(first.StartTime)) || (!first.EndTime.IsZero() && !observed.EndTime.Equal(first.EndTime)) || now.Before(previous) || !now.Before(until) {
			return fail()
		}
		previous = now
		if observed.Status == "DONE" {
			return bytes.Clone(raw), nil
		}
		if observed.Status != "PENDING" && observed.Status != "RUNNING" {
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
