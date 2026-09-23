// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"time"
)

// waitOriginalSubnetDeletionOperation follows only the regional operation
// returned by the original numeric-ID DELETE. DONE does not prove absence.
func (c *ReadClient) waitOriginalSubnetDeletionOperation(ctx context.Context, submission subnetDeletionSubmission, projectNumber string, until time.Time, interval time.Duration) ([]byte, error) {
	fail := func() ([]byte, error) {
		return nil, &ReadError{kind: ReadFailureIdentity, source: "original numeric subnet deletion operation"}
	}
	if c == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || interval <= 0 || interval > time.Second ||
		!validNetworkID(projectNumber) || until.After(submission.receivedAt.Add(15*time.Minute)) {
		return fail()
	}
	original, err := parseSubnetDeletionSubmission(submission.response, submission.target, submission.dispatchedAt, submission.receivedAt)
	if err != nil || original.operationID != submission.operationID || original.operationName != submission.operationName {
		return fail()
	}
	var first subnetSubmissionWire
	if json.Unmarshal(submission.response, &first) != nil {
		return fail()
	}
	previous := c.clock().UTC()
	if previous.Before(submission.receivedAt) || !previous.Before(until) {
		return fail()
	}
	common, _, err := c.readIdentity(ctx, commandContext{account: submission.target.Account, project: submission.target.Project, region: submission.target.Region})
	if err != nil || common.projectNumber != projectNumber {
		return fail()
	}
	args := globalArguments(common, "compute", "operations", "describe", submission.operationName,
		"--region="+submission.target.Region, "--format=json("+submittedNetworkOperationFields+",region)")
	for {
		now := c.clock().UTC()
		if ctx.Err() != nil || now.Before(previous) || !now.Before(until) {
			return fail()
		}
		previous = now
		raw, err := c.run(ctx, "original numeric subnet deletion operation", args)
		if err != nil || ctx.Err() != nil {
			return fail()
		}
		now = c.clock().UTC()
		current, err := parseSubnetDeletionSubmission(raw, submission.target, submission.dispatchedAt, now)
		var observed subnetSubmissionWire
		if err != nil || json.Unmarshal(raw, &observed) != nil || current.operationID != submission.operationID ||
			current.operationName != submission.operationName || !observed.InsertTime.Equal(first.InsertTime) ||
			(!first.StartTime.IsZero() && !observed.StartTime.Equal(first.StartTime)) ||
			(!first.EndTime.IsZero() && !observed.EndTime.Equal(first.EndTime)) || now.Before(previous) || !now.Before(until) {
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
