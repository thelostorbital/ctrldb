// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostsystemd

import (
	"context"
	"os"
	"slices"
	"strconv"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// StopAuthority supplies a fresh, exclusive maintenance decision and durable
// intent before each native stop. Outcome callbacks remain available after a
// lost decision or cancellation; they cannot authorize another manager call.
// The caller must independently stop MongoDB and PBM and verify protection.
// Callbacks run without the observed-engine mutex or D-Bus gate, so admission
// may revalidate that engine and its pinned Docker connections. After dockerd
// stops, callbacks must rely on recorded outcomes rather than running-engine
// checks. The primitive reacquires custody before any subsequent manager call.
type StopAuthority interface {
	BeforeStop(context.Context, string, string, []string) error
	BeforeStopUnit(context.Context, string, uint32, string) error
	RevalidateStop(context.Context) error
	RecordStopQueued(context.Context, StopReceipt) error
	RecordStopCompleted(context.Context, StopReceipt) error
}

type StopReceipt struct {
	Schema             string    `json:"schema"`
	EngineSHA256       string    `json:"engineSHA256"`
	Manager            string    `json:"manager"`
	Unit               string    `json:"unit"`
	OriginalPID        uint32    `json:"originalPid"`
	OriginalInvocation string    `json:"originalInvocation"`
	JobPath            string    `json:"jobPath"`
	JobID              uint32    `json:"jobId"`
	Result             string    `json:"result,omitempty"`
	StoppedVerified    bool      `json:"stoppedVerified"`
	ObservedAt         time.Time `json:"observedAt"`
}

// StopUnits consumes one observed invocation and its D-Bus connection. It
// stops dockerd before containerd, once each, with mode=fail and exact job
// signals. It never kills processes, disables units, retries or starts repair.
// A lost/ambiguous reply leaves the caller's durable intent for investigation.
func (e *ObservedEngine) StopUnits(ctx context.Context, authority StopAuthority) ([]StopReceipt, error) {
	if e == nil || ctx == nil || ctx.Err() != nil || authority == nil || !e.stopAttempted.CompareAndSwap(false, true) || e.Revalidate(ctx) != nil {
		return nil, errManager
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	c := e.namespace.client
	gateHeld := false
	defer func() {
		if !e.closed {
			e.closed = true
			e.closeResources()
		}
		if gateHeld {
			<-c.state.gate
		}
	}()
	// The callbacks may need this same engine's read-only Revalidate method.
	// Relinquish both locks only for the callback, then reacquire before the
	// caller performs another state check or provider action. A callback that
	// closes the engine or loses its deadline cannot regain provider custody.
	callAuthority := func(call func() error) error {
		<-c.state.gate
		gateHeld = false
		e.mu.Unlock()
		err := func() error {
			defer e.mu.Lock()
			return call()
		}()
		if err != nil || e.closed || ctx.Err() != nil {
			return errManager
		}
		select {
		case c.state.gate <- struct{}{}:
			gateHeld = true
		case <-ctx.Done():
			return errManager
		}
		if e.closed || ctx.Err() != nil {
			return errManager
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	select {
	case c.state.gate <- struct{}{}:
		gateHeld = true
	case <-ctx.Done():
		return nil, errManager
	}
	if e.checkStopState(ctx, nil) != nil {
		return nil, errManager
	}
	owner := c.state.owner.Load().(string)
	order := []string{e.files.UnitName(), e.files.ContainerdUnitName()}
	if callAuthority(func() error { return authority.BeforeStop(ctx, e.files.SHA256(), owner, slices.Clone(order)) }) != nil || e.checkStopState(ctx, nil) != nil {
		return nil, errManager
	}
	feed := &jobFeed{units: slices.Clone(order), events: make(chan jobEvent, 8)}
	if !c.state.jobs.CompareAndSwap(nil, feed) {
		return nil, errManager
	}
	for _, unit := range order {
		rule := "type='signal',sender='" + owner + "',path='/org/freedesktop/systemd1',interface='" + manager + "',member='JobRemoved',arg2='" + unit + "'"
		call := c.busCall(ctx, "AddMatch", rule)
		if call.Err != nil || len(call.Body) != 0 {
			return nil, errManager
		}
	}
	obj := c.state.conn.Object(owner, managerPath)
	if callAuthority(func() error { return authority.RevalidateStop(ctx) }) != nil || e.checkStopState(ctx, nil) != nil || c.verifyOwner(ctx, false) != nil {
		return nil, errManager
	}
	subscription := obj.CallWithContext(ctx, manager+".Subscribe", dbus.FlagNoAutoStart)
	if subscription.Err != nil || len(subscription.Body) != 0 {
		return nil, errManager
	}
	completed := []StopReceipt{}
	for _, unit := range order {
		original := e.invocations[1-len(completed)]
		if e.checkStopState(ctx, completed) != nil || callAuthority(func() error { return authority.BeforeStopUnit(ctx, unit, original.pid, original.invocation) }) != nil || callAuthority(func() error { return authority.RevalidateStop(ctx) }) != nil || e.checkStopState(ctx, completed) != nil {
			return nil, errManager
		}
		var job dbus.ObjectPath
		if obj.CallWithContext(ctx, manager+".StopUnit", dbus.FlagNoAutoStart, unit, "fail").Store(&job) != nil || jobID(job) == 0 || c.state.untrusted.Load() {
			return nil, errManager
		}
		receipt := StopReceipt{Schema: "HostUnitStopV1", EngineSHA256: e.files.SHA256(), Manager: owner, Unit: unit, OriginalPID: original.pid, OriginalInvocation: original.invocation, JobPath: string(job), JobID: jobID(job), ObservedAt: walltime.Now()}
		if callAuthority(func() error { return recordStop(ctx, authority, receipt, false) }) != nil {
			return nil, errManager
		}
		event, err := waitStartJob(ctx, c, feed, StartReceipt{JobID: receipt.JobID, JobPath: receipt.JobPath, Unit: unit})
		if err != nil {
			return nil, errManager
		}
		receipt.Result = event.result
		receipt.ObservedAt = walltime.Now()
		receipt.StoppedVerified = event.result == "done" && e.checkStopState(ctx, append(slices.Clone(completed), receipt)) == nil
		if callAuthority(func() error { return recordStop(ctx, authority, receipt, true) }) != nil || !receipt.StoppedVerified {
			return nil, errManager
		}
		completed = append(completed, receipt)
	}
	if callAuthority(func() error { return authority.RevalidateStop(ctx) }) != nil || e.checkStopState(ctx, completed) != nil {
		return nil, errManager
	}
	return slices.Clone(completed), nil
}

func recordStop(ctx context.Context, a StopAuthority, receipt StopReceipt, completed bool) error {
	recordCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	if completed {
		return a.RecordStopCompleted(recordCtx, receipt)
	}
	return a.RecordStopQueued(recordCtx, receipt)
}

// Caller holds e.mu and the connection gate. Already stopped units must remain
// inactive; every remaining invocation must still be the exact observed one.
func (e *ObservedEngine) checkStopState(ctx context.Context, completed []StopReceipt) error {
	if e == nil || e.closed || ctx.Err() != nil || len(e.invocations) != 2 || len(e.processes) != 2 || len(e.identities) != 2 || len(completed) > 2 || e.runtime.Revalidate(ctx) != nil || e.namespace.installedState(ctx, e.files, e.directory) != nil {
		return errManager
	}
	for path, identity := range e.identities {
		current, err := os.Lstat(path)
		if err != nil || !os.SameFile(identity, current) || identity.Mode() != current.Mode() {
			return errManager
		}
	}
	order := []string{e.files.UnitName(), e.files.ContainerdUnitName()}
	for i, receipt := range completed {
		original := e.invocations[1-i]
		if receipt.Schema != "HostUnitStopV1" || receipt.EngineSHA256 != e.files.SHA256() || receipt.Manager != e.namespace.client.state.owner.Load().(string) || receipt.Unit != order[i] || receipt.OriginalPID != original.pid || receipt.OriginalInvocation != original.invocation || receipt.JobID == 0 || receipt.JobPath != "/org/freedesktop/systemd1/job/"+strconv.FormatUint(uint64(receipt.JobID), 10) || receipt.Result != "done" {
			return errManager
		}
	}
	for i, original := range e.invocations {
		if slices.Contains(order[:len(completed)], original.unit) {
			if checkInactiveDefinition(ctx, e.namespace.client, e.files, original.unit, e.directory, original.pid) != nil {
				return errManager
			}
			continue
		}
		pid, invocation, err := checkRunningDefinition(ctx, e.namespace.client, e.files, original.unit, e.directory)
		if err != nil || pid != original.pid || invocation != original.invocation || e.processes[i].Revalidate(ctx) != nil {
			return errManager
		}
	}
	if ctx.Err() != nil || e.runtime.Revalidate(ctx) != nil || e.namespace.client.verifyOwner(ctx, false) != nil {
		return errManager
	}
	return nil
}

// checkInactiveDefinition verifies a unit this session stopped; stopped is its
// original main process. systemd forgets that process only when it unloads the
// unit, and it keeps an inactive unit loaded while another loaded unit refers
// to it: the automation services are ordered after the engine, so on a real
// deployment the engine keeps its last ExecMainPID until the next boot (live
// attempts 180 and 181). MainPID, checked below, must still be zero.
func checkInactiveDefinition(ctx context.Context, c *Client, files host.EngineFiles, name, directory string, stopped uint32) error {
	obj := c.state.conn.Object(c.state.owner.Load().(string), unitPath(name))
	for _, property := range definitionProperties(files, name, directory) {
		var value dbus.Variant
		if obj.CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", dbus.FlagNoAutoStart, property.Interface, property.Name).Store(&value) != nil || c.state.untrusted.Load() || ctx.Err() != nil {
			return errManager
		}
		if property.Name == "ExecStartEx" {
			// systemd may retain the old PID/timestamps. Recheck the parsed
			// command itself, even after the invocation is inactive.
			if value.Signature() != dbus.SignatureOf([]execCommand{}) {
				return errManager
			}
			var commands []execCommand
			want := property.Value.([]execCommand)
			if value.Store(&commands) != nil || len(commands) != 1 || len(want) != 1 || commands[0].Path != want[0].Path || !slices.Equal(commands[0].Args, want[0].Args) || !slices.Equal(commands[0].Flags, want[0].Flags) {
				return errManager
			}
			continue
		}
		if property.Name == "ExecMainPID" && stopped > 1 && matchesProperty(value, stopped) {
			continue
		}
		if !matchesProperty(value, property.Value) {
			return errManager
		}
	}
	return nil
}
