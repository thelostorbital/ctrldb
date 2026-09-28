// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"time"
)

// Poll only the original global operation by its returned name and numeric ID.
// A RUNNING insert is normal; no list, rediscovery or second insert can replace
// this operation. The caller's original preparation deadline bounds every read.
func (c *ReadClient) waitOriginalFirewallOperation(ctx context.Context, submission firewallSubmission, projectNumber string, until time.Time, interval time.Duration) ([]byte, error) {
	fail := func() ([]byte, error) {
		return nil, &ReadError{kind: ReadFailureIdentity, source: "original administrative firewall operation"}
	}
	if c == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || interval <= 0 || interval > time.Second || projectNumber == "" {
		return fail()
	}
	original, err := parseFirewallSubmission(submission.response, submission.target, submission.dispatchedAt, submission.receivedAt)
	if err != nil || original.operationID != submission.operationID || original.firewallID != submission.firewallID {
		return fail()
	}
	var first firewallSubmissionWire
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
		raw, err := c.run(ctx, "original administrative firewall operation", args)
		if err != nil || ctx.Err() != nil {
			return fail()
		}
		now = c.clock().UTC()
		current, err := parseFirewallSubmission(raw, submission.target, submission.dispatchedAt, now)
		var wire firewallSubmissionWire
		if err != nil || json.Unmarshal(raw, &wire) != nil || current.operationID != submission.operationID || current.firewallID != submission.firewallID || !wire.InsertTime.Equal(first.InsertTime) || (!first.StartTime.IsZero() && !wire.StartTime.Equal(first.StartTime)) || (!first.EndTime.IsZero() && !wire.EndTime.Equal(first.EndTime)) || now.Before(previous) || !now.Before(until) {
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
