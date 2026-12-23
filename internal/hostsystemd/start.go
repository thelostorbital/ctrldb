// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostsystemd

import (
	"context"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// StartAuthority must bind the loaded engine, verified runtime and volume to
// current exclusive host ownership. BeforeStart and BeforeUnit must durably
// record intent before returning. Revalidate checks custody and approval again.
// Receipts preserve observed effects; they cannot authorize retries or cleanup.
type StartAuthority interface {
	BeforeStart(context.Context, string, string, []string) error
	BeforeUnit(context.Context, string) error
	Revalidate(context.Context) error
	RecordQueued(context.Context, StartReceipt) error
	RecordCompleted(context.Context, StartReceipt) error
}
type StartReceipt struct {
	Schema          string    `json:"schema"`
	EngineSHA256    string    `json:"engineSHA256"`
	Manager         string    `json:"manager"`
	Unit            string    `json:"unit"`
	JobPath         string    `json:"jobPath"`
	JobID           uint32    `json:"jobId"`
	Result          string    `json:"result,omitempty"`
	RunningVerified bool      `json:"runningVerified"`
	MainPID         uint32    `json:"mainPid,omitempty"`
	InvocationID    string    `json:"invocationId,omitempty"`
	ObservedAt      time.Time `json:"observedAt"`
}
type jobEvent struct {
	id           uint32
	path         dbus.ObjectPath
	unit, result string
}
type jobFeed struct {
	units  []string
	events chan jobEvent
}
type jobSignalHandler struct{ state *connectionState }

func (h *jobSignalHandler) DeliverSignal(iface, name string, s *dbus.Signal) {
	feed := h.state.jobs.Load()
	if feed == nil || iface != manager || name != "JobRemoved" {
		return
	}
	if s == nil || s.Sender != h.state.owner.Load().(string) || s.Path != managerPath || len(s.Body) != 4 {
		h.state.untrusted.Store(true)
		return
	}
	id, okID := s.Body[0].(uint32)
	path, okPath := s.Body[1].(dbus.ObjectPath)
	unit, okUnit := s.Body[2].(string)
	result, okResult := s.Body[3].(string)
	if !okID || !okPath || !okUnit || !okResult || id == 0 || jobID(path) != id || !validJobResult(result) {
		h.state.untrusted.Store(true)
		return
	}
	if !slices.Contains(feed.units, unit) {
		return
	}
	select {
	case feed.events <- jobEvent{id, path, unit, result}:
	default:
		h.state.untrusted.Store(true)
	}
}
func validJobResult(result string) bool {
	switch result {
	case "done", "canceled", "timeout", "failed", "dependency", "skipped":
		return true
	}
	return false
}
func jobID(path dbus.ObjectPath) uint32 {
	const prefix = "/org/freedesktop/systemd1/job/"
	value := strings.TrimPrefix(string(path), prefix)
	n, err := strconv.ParseUint(value, 10, 32)
	if err != nil || n == 0 || prefix+strconv.FormatUint(n, 10) != string(path) {
		return 0
	}
	return uint32(n)
}

// RunningUnits records systemd's completed start jobs and current service
// invocations. It does not prove daemon socket isolation or database readiness.
type RunningUnits struct {
	loaded   *LoadedUnits
	receipts []StartReceipt
}

func (r *RunningUnits) Receipts() []StartReceipt {
	if r == nil {
		return nil
	}
	return slices.Clone(r.receipts)
}
func (r *RunningUnits) Close() {
	if r != nil && r.loaded != nil {
		r.loaded.Close()
	}
}

// StartUnits starts containerd and then dockerd once, using mode=fail. It never
// replaces jobs, retries an ambiguous dispatch, enables services or stops work
// on cancellation. See systemd v255 org.freedesktop.systemd1 StartUnit/JobRemoved.
func (l *LoadedUnits) StartUnits(ctx context.Context, a StartAuthority) (*RunningUnits, error) {
	if ctx == nil || a == nil || l == nil || l.startAttempted == nil || !l.startAttempted.CompareAndSwap(false, true) {
		return nil, errManager
	}
	if l.Revalidate(ctx) != nil {
		return nil, errManager
	}
	c := l.namespace.client
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	select {
	case c.state.gate <- struct{}{}:
		defer func() { <-c.state.gate }()
	case <-ctx.Done():
		return nil, errManager
	}
	good := false
	defer func() {
		if !good {
			c.Close()
		}
	}()
	if l.checkStartState(ctx, nil) != nil {
		return nil, errManager
	}
	owner := c.state.owner.Load().(string)
	if a.BeforeStart(ctx, l.files.SHA256(), owner, slices.Clone(l.namespace.names)) != nil {
		return nil, errManager
	}
	feed := &jobFeed{units: slices.Clone(l.namespace.names), events: make(chan jobEvent, 8)}
	if !c.state.jobs.CompareAndSwap(nil, feed) {
		return nil, errManager
	}
	// Establish bounded delivery before the first start can finish. Rules use
	// sealed unit names and the already verified unique PID1 bus owner.
	for _, unit := range feed.units {
		rule := "type='signal',sender='" + owner + "',path='/org/freedesktop/systemd1',interface='" + manager + "',member='JobRemoved',arg2='" + unit + "'"
		call := c.busCall(ctx, "AddMatch", rule)
		if call.Err != nil || len(call.Body) != 0 {
			return nil, errManager
		}
	}
	obj := c.state.conn.Object(owner, managerPath)
	if a.Revalidate(ctx) != nil || c.verifyOwner(ctx, false) != nil {
		return nil, errManager
	}
	subscription := obj.CallWithContext(ctx, manager+".Subscribe", dbus.FlagNoAutoStart)
	if subscription.Err != nil || len(subscription.Body) != 0 {
		return nil, errManager
	}
	running := &RunningUnits{loaded: l}
	for _, unit := range l.namespace.names {
		if l.checkStartState(ctx, running.receipts) != nil || a.BeforeUnit(ctx, unit) != nil || a.Revalidate(ctx) != nil || l.checkStartState(ctx, running.receipts) != nil {
			return nil, errManager
		}
		var job dbus.ObjectPath
		if obj.CallWithContext(ctx, manager+".StartUnit", dbus.FlagNoAutoStart, unit, "fail").Store(&job) != nil || jobID(job) == 0 || c.state.untrusted.Load() {
			return nil, errManager
		}
		receipt := StartReceipt{Schema: "HostUnitStartV1", EngineSHA256: l.files.SHA256(), Manager: owner, Unit: unit, JobPath: string(job), JobID: jobID(job), ObservedAt: walltime.Now()}
		if recordStart(ctx, a, receipt, false) != nil {
			return nil, errManager
		}
		event, err := waitStartJob(ctx, c, feed, receipt)
		if err != nil {
			return nil, errManager
		}
		receipt.Result = event.result
		if event.result == "done" {
			receipt.MainPID, receipt.InvocationID, err = checkRunningDefinition(ctx, c, l.files, unit, l.directory)
		}
		receipt.RunningVerified = event.result == "done" && err == nil
		receipt.ObservedAt = walltime.Now()
		if recordStart(ctx, a, receipt, true) != nil || event.result != "done" || err != nil {
			return nil, errManager
		}
		running.receipts = append(running.receipts, receipt)
	}
	if a.Revalidate(ctx) != nil || l.checkStartState(ctx, running.receipts) != nil {
		return nil, errManager
	}
	good = true
	return running, nil
}
func recordStart(ctx context.Context, a StartAuthority, r StartReceipt, completed bool) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	if completed {
		return a.RecordCompleted(ctx, r)
	}
	return a.RecordQueued(ctx, r)
}
func waitStartJob(ctx context.Context, c *Client, feed *jobFeed, want StartReceipt) (jobEvent, error) {
	for {
		if ctx.Err() != nil || c.state.untrusted.Load() {
			return jobEvent{}, errManager
		}
		select {
		case <-ctx.Done():
			return jobEvent{}, errManager
		case <-c.state.conn.Context().Done():
			return jobEvent{}, errManager
		case event := <-feed.events:
			if event.id != want.JobID || string(event.path) != want.JobPath || event.unit != want.Unit || c.verifyOwner(ctx, false) != nil {
				return jobEvent{}, errManager
			}
			return event, nil
		}
	}
}
func (l *LoadedUnits) checkStartState(ctx context.Context, started []StartReceipt) error {
	if l.checkIdentities() != nil || l.namespace.installedState(ctx, l.files, l.directory) != nil {
		return errManager
	}
	for index, unit := range l.namespace.names {
		if index >= len(started) {
			if checkDefinition(ctx, l.namespace.client, l.files, unit, l.directory) != nil {
				return errManager
			}
			continue
		}
		pid, invocation, err := checkRunningDefinition(ctx, l.namespace.client, l.files, unit, l.directory)
		if err != nil || pid != started[index].MainPID || invocation != started[index].InvocationID || started[index].Unit != unit {
			return errManager
		}
	}
	if ctx.Err() != nil || l.checkIdentities() != nil || l.namespace.client.state.untrusted.Load() || l.namespace.client.verifyOwner(ctx, false) != nil {
		return errManager
	}
	return nil
}
func (r *RunningUnits) Revalidate(ctx context.Context) error {
	if r == nil || r.loaded == nil || len(r.receipts) != 2 || ctx == nil {
		return errManager
	}
	c := r.loaded.namespace.client
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	select {
	case c.state.gate <- struct{}{}:
		defer func() { <-c.state.gate }()
	case <-ctx.Done():
		return errManager
	}
	return r.loaded.checkStartState(ctx, r.receipts)
}

func invocationHex(value []byte) string {
	if len(value) != 16 {
		return ""
	}
	nonzero := false
	for _, v := range value {
		nonzero = nonzero || v != 0
	}
	if !nonzero {
		return ""
	}
	return hex.EncodeToString(value)
}
