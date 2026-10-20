// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"time"
)

// waitOriginalInstancePowerOperation reads only the operation returned by the
// original numeric-ID stop/start dispatch. DONE is provider operation evidence;
// it does not prove instance state, attached disk identity, or guest recovery.
// The caller must retain the submission and perform those separate readbacks.
func (c *ReadClient) waitOriginalInstancePowerOperation(ctx context.Context, submission instancePowerSubmission, projectNumber string, until time.Time, interval time.Duration) ([]byte, error) {
	fail := func() ([]byte, error) {
		return nil, &ReadError{kind: ReadFailureIdentity, source: "original numeric VM power operation"}
	}
	if c == nil || c.clock == nil || ctx == nil || ctx.Err() != nil ||
		interval <= 0 || interval > time.Second || !validNetworkID(projectNumber) ||
		until.After(submission.receivedAt.Add(15*time.Minute)) {
		return fail()
	}
	original, err := parseInstancePowerSubmission(submission.response, submission.target, submission.dispatchedAt, submission.receivedAt)
	if err != nil || original.operationID != submission.operationID || original.operationName != submission.operationName {
		return fail()
	}
	var last instanceSubmissionWire
	if json.Unmarshal(submission.response, &last) != nil {
		return fail()
	}
	previous := c.clock().UTC()
	if previous.Before(submission.receivedAt) || !previous.Before(until) {
		return fail()
	}
	// The identity lookup and each operation read share the caller's bounded
	// observation window, even when a provider call stalls.
	ctx, cancel := context.WithTimeout(ctx, until.Sub(previous))
	defer cancel()
	common, _, err := c.readIdentity(ctx, commandContext{account: submission.target.Account, project: submission.target.Project, zone: submission.target.Zone})
	if err != nil || common.projectNumber != projectNumber {
		return fail()
	}
	args := append(globalArguments(common, "compute", "operations", "describe", submission.operationName),
		"--zone="+submission.target.Zone, "--format=json("+instanceOperationProjection+")")
	for {
		now := c.clock().UTC()
		if ctx.Err() != nil || now.Before(previous) || !now.Before(until) {
			return fail()
		}
		previous = now
		raw, err := c.run(ctx, "original numeric VM power operation", args)
		if err != nil || ctx.Err() != nil {
			return fail()
		}
		now = c.clock().UTC()
		current, err := parseInstancePowerSubmission(raw, submission.target, submission.dispatchedAt, now)
		var observed instanceSubmissionWire
		if err != nil || json.Unmarshal(raw, &observed) != nil ||
			current.operationID != submission.operationID || current.operationName != submission.operationName ||
			!observed.InsertTime.Equal(last.InsertTime) ||
			(!last.StartTime.IsZero() && !observed.StartTime.Equal(last.StartTime)) ||
			(!last.EndTime.IsZero() && !observed.EndTime.Equal(last.EndTime)) ||
			observed.Progress < last.Progress ||
			(last.Status == "RUNNING" && observed.Status == "PENDING") ||
			(last.Status == "DONE" && observed.Status != "DONE") ||
			now.Before(previous) || !now.Before(until) {
			return fail()
		}
		previous, last = now, observed
		if observed.Status == "DONE" {
			return bytes.Clone(raw), nil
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
