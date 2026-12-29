// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"time"
)

// A precondition is distinct from the post-operation readback: RUNNING permits
// consideration of a stop, while TERMINATED permits consideration of a start.
// It supplies no ownership, approval, clean guest stop or recovery authority.
// The coordinator must establish those independently and revalidate this
// evidence immediately before its single journaled dispatch.
type instancePowerPrecondition struct {
	instancePowerState
	target sdkInstancePowerIDTarget
}

func (p instancePowerPrecondition) current(target sdkInstancePowerIDTarget, expected instancePowerExpectation, at time.Time) bool {
	state := "RUNNING"
	if target.Action == "start" {
		state = "TERMINATED"
	}
	return target.valid() && p.target == target && p.instancePowerState.current(expected, state, at)
}

func (c *ReadClient) observeOriginalInstancePowerPrecondition(ctx context.Context, target sdkInstancePowerIDTarget, expected instancePowerExpectation, projectNumber string, until time.Time) (instancePowerPrecondition, error) {
	var result instancePowerPrecondition
	fail := func() (instancePowerPrecondition, error) {
		return result, &ReadError{kind: ReadFailureIdentity, source: "original numeric VM power precondition"}
	}
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil ||
		!target.valid() || target.Account != expected.host.Account ||
		target.Project != expected.host.Project || target.Zone != expected.host.Zone ||
		target.InstanceID != expected.host.Instance.ID {
		return fail()
	}
	started := c.clock().UTC()
	state := "RUNNING"
	if target.Action == "start" {
		state = "TERMINATED"
	}
	var err error
	result.instancePowerState, err = c.observeOriginalInstancePowerState(ctx, expected, projectNumber, state, started, until)
	if err != nil {
		return fail()
	}
	result.target = target
	return result, nil
}
