// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// This expectation must come from the original reviewed deployment. It is not
// ownership or power-change authority, and cannot authorize a provider write.
type instancePowerExpectation struct {
	host        HostDiskTarget
	boot, data  HostDiskCapacity
	machineType string
}

func (e instancePowerExpectation) valid(now time.Time) bool {
	if !validHostDiskTarget(e.host, now) || !networkNamePattern.MatchString(e.machineType) {
		return false
	}
	for _, disk := range []HostDiskCapacity{e.boot, e.data} {
		if disk.SizeGiB < 1 || disk.SizeGiB > 65536 {
			return false
		}
		switch disk.Type {
		case "pd-standard", "pd-balanced", "pd-ssd":
		default:
			return false
		}
	}
	return true
}

// Partial observations may be returned for investigation, but only the fully
// bracketed readback receives a lifetime. Even a current readback proves no
// guest boot, filesystem, database, backup health or released maintenance fence.
type instancePowerReadback struct {
	instancePowerState
	action    string
	operation []byte
}

type instancePowerState struct {
	expected               instancePowerExpectation
	state                  string
	instances              [3][]byte
	disks                  [2][2][]byte
	observedAt, validUntil time.Time
}

func (r instancePowerReadback) current(expected instancePowerExpectation, action string, at time.Time) bool {
	state := "TERMINATED"
	if action == "start" {
		state = "RUNNING"
	}
	return r.instancePowerState.current(expected, state, at) &&
		r.action == action && (action == "stop" || action == "start") && len(r.operation) != 0
}

func (r instancePowerState) current(expected instancePowerExpectation, state string, at time.Time) bool {
	return !r.observedAt.IsZero() && !at.Before(r.observedAt) && at.Before(r.validUntil) &&
		r.expected == expected && r.state == state && (state == "RUNNING" || state == "TERMINATED")
}

type instancePowerWire struct {
	hostInstanceWire
	DeletionProtection *bool  `json:"deletionProtection"`
	MachineType        string `json:"machineType"`
}

const instancePowerProjection = hostInstanceProjection + ",deletionProtection,machineType"

func parseInstancePowerReadback(raw []byte, expected instancePowerExpectation, state string) ([]byte, error) {
	var vm instancePowerWire
	if len(raw) == 0 || len(raw) > readStdoutLimit || decodeNetworkProviderJSON(raw, &vm) != nil ||
		!backupAuditExactJSON(raw, "id name selfLink zone creationTimestamp status disks source deviceName index boot autoDelete interface mode type deletionProtection machineType") ||
		!vm.matchesPowerState(expected.host, state) ||
		vm.DeletionProtection == nil || !*vm.DeletionProtection ||
		!computeSelfLinkMatches(vm.MachineType, "projects/"+expected.host.Project+"/zones/"+expected.host.Zone+"/machineTypes/"+expected.machineType) {
		return nil, errInstancePowerID
	}
	return json.Marshal(vm)
}

// observeOriginalInstancePower follows only the originally dispatched numeric
// operation, then reads the original VM and both original disks twice, followed
// by a final VM bracket. Reads never fall back to names or dispatch mutations.
// The caller must separately journal all evidence and verify guest recovery.
func (c *ReadClient) observeOriginalInstancePower(ctx context.Context, submission instancePowerSubmission, expected instancePowerExpectation, projectNumber string, until time.Time, interval time.Duration) (instancePowerReadback, error) {
	var result instancePowerReadback
	// Refusals are numbered in source order; the read error still matches.
	fail := func(step int) (instancePowerReadback, error) {
		return result, refusalError{&ReadError{kind: ReadFailureIdentity, source: "original numeric VM power readback"}, fmt.Sprintf("power readback step %d", step)}
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 ||
		ctx == nil || ctx.Err() != nil || !validNetworkID(projectNumber) ||
		interval <= 0 || interval > time.Second {
		return fail(1)
	}
	started := c.clock().UTC()
	target := expected.host
	if !expected.valid(started) || !started.Before(until) ||
		started.Before(submission.receivedAt) || until.After(submission.receivedAt.Add(15*time.Minute)) ||
		submission.target.Account != target.Account || submission.target.Project != target.Project ||
		submission.target.Zone != target.Zone || submission.target.InstanceID != target.Instance.ID {
		return fail(2)
	}
	// Bound the complete observation, including identity discovery and all
	// post-operation reads, rather than only the operation poll loop.
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	completed, err := c.waitOriginalInstancePowerOperation(ctx, submission, projectNumber, until, interval)
	if err != nil || ctx.Err() != nil {
		return result, refusalError{&ReadError{kind: ReadFailureIdentity, source: "original numeric VM power readback"}, refusalStage("power readback step 3", err)}
	}
	result.operation = bytes.Clone(completed)
	readStarted := c.clock().UTC()
	if readStarted.Before(started) || !readStarted.Before(until) {
		return fail(4)
	}
	state := "TERMINATED"
	if submission.target.Action == "start" {
		state = "RUNNING"
	}
	result.instancePowerState, err = c.observeOriginalInstancePowerState(ctx, expected, projectNumber, state, readStarted, until)
	if err != nil {
		return fail(5)
	}
	result.action = submission.target.Action
	return result, nil
}

// Shared by distinct pre-dispatch and post-operation evidence types. This
// helper only reads provider state; it neither follows nor dispatches operations.
func (c *ReadClient) observeOriginalInstancePowerState(ctx context.Context, expected instancePowerExpectation, projectNumber, state string, readStarted, until time.Time) (instancePowerState, error) {
	var result instancePowerState
	fail := func() (instancePowerState, error) {
		return result, &ReadError{kind: ReadFailureIdentity, source: "original numeric VM power state"}
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 ||
		ctx == nil || ctx.Err() != nil || !validNetworkID(projectNumber) ||
		!expected.valid(readStarted) || !readStarted.Before(until) ||
		(state != "RUNNING" && state != "TERMINATED") {
		return fail()
	}
	target := expected.host
	ttl := c.evidenceTTL
	if ttl > time.Minute {
		ttl = time.Minute
	}
	if short := readStarted.Add(ttl); short.Before(until) {
		until = short
	}
	reads, stopReads := context.WithTimeout(ctx, until.Sub(readStarted))
	defer stopReads()
	previous := readStarted
	current := func() bool {
		now := c.clock().UTC()
		ok := reads.Err() == nil && !now.Before(previous) && now.Before(until)
		previous = now
		return ok
	}
	common, err := c.readIdentity(reads, commandContext{account: target.Account, project: target.Project, zone: target.Zone})
	if err != nil || common.projectNumber != projectNumber || !current() {
		return fail()
	}
	var originalVM []byte
	var originalDisks [2][]byte
	for pass := range 3 {
		raw, err := c.readInstancePowerVM(reads, common, target.Instance.ID)
		if err != nil || !current() {
			return fail()
		}
		canonical, err := parseInstancePowerReadback(raw, expected, state)
		if err != nil || (pass > 0 && !bytes.Equal(canonical, originalVM)) {
			return fail()
		}
		originalVM = canonical
		result.instances[pass] = bytes.Clone(raw)
		if pass == 2 {
			break
		}
		for index, disk := range []HostDiskIdentity{target.Boot, target.Data} {
			raw, err := c.readHostDiskMetadata(reads, common, disk.ID, true)
			if err != nil || !current() {
				return fail()
			}
			var observed hostDiskCapacityWire
			capacity := expected.boot
			if index == 1 {
				capacity = expected.data
			}
			if decodeHostDiskJSON(raw, &observed) != nil || !observed.matches(target, disk) ||
				!observed.validCapacity(target, true) || observed.capacity(target) != capacity {
				return fail()
			}
			canonical, err := json.Marshal(observed)
			if err != nil || (pass > 0 && !bytes.Equal(canonical, originalDisks[index])) {
				return fail()
			}
			originalDisks[index] = canonical
			result.disks[pass][index] = bytes.Clone(raw)
		}
	}
	if !current() {
		return fail()
	}
	result.expected, result.state = expected, state
	result.observedAt, result.validUntil = readStarted, until
	return result, nil
}
