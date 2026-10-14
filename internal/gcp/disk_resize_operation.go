// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"time"
)

// waitOriginalDiskResizeOperation observes only the zonal operation returned
// directly by numeric-ID resize. DONE never proves provider or filesystem capacity.
func (c *ReadClient) waitOriginalDiskResizeOperation(ctx context.Context, submission diskResizeSubmission, projectNumber string, until time.Time, interval time.Duration) ([]byte, error) {
	fail := func() ([]byte, error) {
		return nil, &ReadError{kind: ReadFailureIdentity, source: "original numeric disk resize operation"}
	}
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || interval <= 0 || interval > time.Second ||
		!validNetworkID(projectNumber) || until.After(submission.receivedAt.Add(15*time.Minute)) {
		return fail()
	}
	original, err := parseDiskResizeSubmission(submission.response, submission.target, submission.dispatchedAt, submission.receivedAt)
	if err != nil || original.operationID != submission.operationID || original.operationName != submission.operationName {
		return fail()
	}
	var first diskSubmissionWire
	if json.Unmarshal(submission.response, &first) != nil {
		return fail()
	}
	previous := c.clock().UTC()
	if previous.Before(submission.receivedAt) || !previous.Before(until) {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(previous))
	defer cancel()
	common, _, err := c.readIdentity(ctx, commandContext{account: submission.target.Account, project: submission.target.Project, zone: submission.target.Zone})
	if err != nil || common.projectNumber != projectNumber {
		return fail()
	}
	args := append(globalArguments(common, "compute", "operations", "describe", submission.operationName),
		"--zone="+submission.target.Zone, "--format=json("+instanceOperationProjection+")")
	last := first
	for {
		now := c.clock().UTC()
		if ctx.Err() != nil || now.Before(previous) || !now.Before(until) {
			return fail()
		}
		previous = now
		raw, err := c.run(ctx, "original numeric disk resize operation", args)
		if err != nil || ctx.Err() != nil {
			return fail()
		}
		now = c.clock().UTC()
		current, err := parseDiskResizeSubmission(raw, submission.target, submission.dispatchedAt, now)
		var observed diskSubmissionWire
		if err != nil || json.Unmarshal(raw, &observed) != nil || current.operationID != submission.operationID ||
			current.operationName != submission.operationName || !observed.InsertTime.Equal(first.InsertTime) || observed.Progress < last.Progress || (last.Status == "RUNNING" && observed.Status == "PENDING") || (last.Status == "DONE" && observed.Status != "DONE") ||
			(!last.StartTime.IsZero() && !observed.StartTime.Equal(last.StartTime)) ||
			(!last.EndTime.IsZero() && !observed.EndTime.Equal(last.EndTime)) || now.Before(previous) || !now.Before(until) {
			return fail()
		}
		previous = now
		last = observed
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
