// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostsystemd

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

type startBus struct {
	running       map[string]uint32
	permitted     string
	subscribed    bool
	matches       int
	starts        []string
	stops         []string
	permittedStop string
	fault         string
	afterDispatch func()
	// stopped keeps each stopped unit's last main process, as systemd does
	// while another loaded unit refers to it.
	stopped map[string]uint32
}

func (s *startBus) reply(t *testing.T, b *fakeBus, r, m *dbus.Message, method string) *dbus.Message {
	t.Helper()
	m.Headers[dbus.FieldSender] = dbus.MakeVariant(b.owner)
	switch method {
	case "AddMatch":
		m.Headers[dbus.FieldSender] = dbus.MakeVariant(busName)
		if len(r.Body) != 1 {
			t.Fatal("invalid match")
		}
		rule, ok := r.Body[0].(string)
		if !ok || !strings.Contains(rule, "sender='"+b.owner+"'") || !strings.Contains(rule, "member='JobRemoved'") || !strings.Contains(rule, "arg2='ctrldb-example-") {
			t.Fatal("unbounded subscription")
		}
		s.matches++
	case "Subscribe":
		if len(r.Body) != 0 || s.matches != 2 {
			t.Fatal("subscription out of order")
		}
		s.subscribed = true
	case "StartUnit":
		if !s.subscribed || len(r.Body) != 2 || r.Body[1] != "fail" || r.Body[0] != s.permitted {
			t.Fatal("start lacks exact intent or would replace jobs")
		}
		unit := r.Body[0].(string)
		if slices.Contains(s.starts, unit) {
			t.Fatal("repeated dispatch")
		}
		s.starts = append(s.starts, unit)
		if s.afterDispatch != nil {
			s.afterDispatch()
		}
		id := uint32(20 + len(s.starts))
		job := dbus.ObjectPath("/org/freedesktop/systemd1/job/" + strconv.FormatUint(uint64(id), 10))
		m.Body = []any{job}
		if s.fault == "lost reply" {
			return nil
		}
		if s.fault == "bad path" {
			m.Body = []any{dbus.ObjectPath("/foreign/job")}
			break
		}
		s.running[unit] = uint32(200 + len(s.starts))
		result := "done"
		if s.fault == "failed job" {
			result = "failed"
		}
		sender := b.owner
		if s.fault == "forged signal" {
			sender = ":1.999"
		}
		signal := &dbus.Message{Type: dbus.TypeSignal, Headers: map[dbus.HeaderField]dbus.Variant{
			dbus.FieldPath: dbus.MakeVariant(managerPath), dbus.FieldInterface: dbus.MakeVariant(manager), dbus.FieldMember: dbus.MakeVariant("JobRemoved"), dbus.FieldSender: dbus.MakeVariant(sender), dbus.FieldDestination: dbus.MakeVariant(":1.400"),
		}, Body: []any{id, job, unit, result}}
		if s.fault == "wrong job" {
			signal.Body[0] = id + 1
			signal.Body[1] = dbus.ObjectPath("/org/freedesktop/systemd1/job/" + strconv.FormatUint(uint64(id+1), 10))
		}
		signal.Headers[dbus.FieldSignature] = dbus.MakeVariant(dbus.SignatureOf(signal.Body...))
		if s.fault != "missing signal" {
			b.pendingSignals = append(b.pendingSignals, signal)
		}
	case "StopUnit":
		if !s.subscribed || len(r.Body) != 2 || r.Body[1] != "fail" || r.Body[0] != s.permittedStop {
			t.Fatal("stop lacks exact intent or would replace jobs")
		}
		unit := r.Body[0].(string)
		if slices.Contains(s.stops, unit) || s.running[unit] <= 1 {
			t.Fatal("repeated or inactive stop")
		}
		s.stops = append(s.stops, unit)
		id := uint32(40 + len(s.stops))
		job := dbus.ObjectPath("/org/freedesktop/systemd1/job/" + strconv.FormatUint(uint64(id), 10))
		m.Body = []any{job}
		if s.fault == "lost stop reply" {
			return nil
		}
		if s.fault == "bad stop path" {
			m.Body = []any{dbus.ObjectPath("/foreign/job")}
			break
		}
		result := "done"
		if s.fault == "failed stop job" {
			result = "failed"
		}
		if result == "done" && s.fault != "active after stop" {
			if s.stopped == nil {
				s.stopped = map[string]uint32{}
			}
			s.stopped[unit] = s.running[unit]
			delete(s.running, unit)
		}
		sender := b.owner
		if s.fault == "forged stop signal" {
			sender = ":1.999"
		}
		signal := &dbus.Message{Type: dbus.TypeSignal, Headers: map[dbus.HeaderField]dbus.Variant{
			dbus.FieldPath: dbus.MakeVariant(managerPath), dbus.FieldInterface: dbus.MakeVariant(manager), dbus.FieldMember: dbus.MakeVariant("JobRemoved"), dbus.FieldSender: dbus.MakeVariant(sender), dbus.FieldDestination: dbus.MakeVariant(":1.400"),
		}, Body: []any{id, job, unit, result}}
		if s.fault == "wrong stop job" {
			signal.Body[0] = id + 1
			signal.Body[1] = dbus.ObjectPath("/org/freedesktop/systemd1/job/" + strconv.FormatUint(uint64(id+1), 10))
		}
		signal.Headers[dbus.FieldSignature] = dbus.MakeVariant(dbus.SignatureOf(signal.Body...))
		if s.fault != "missing stop signal" {
			b.pendingSignals = append(b.pendingSignals, signal)
		}
	}
	if len(m.Body) > 0 {
		m.Headers[dbus.FieldSignature] = dbus.MakeVariant(dbus.SignatureOf(m.Body...))
	}
	return m
}
func (s *startBus) property(r *dbus.Message, d *definitionBus) (dbus.Variant, bool) {
	for unit, pid := range s.running {
		if r.Headers[dbus.FieldPath].Value() != unitPath(unit) {
			continue
		}
		key := r.Body[1].(string)
		switch key {
		case "ActiveState":
			return dbus.MakeVariant("active"), true
		case "SubState":
			return dbus.MakeVariant("running"), true
		case "MainPID", "ExecMainPID":
			if s.fault == "zero pid" {
				return dbus.MakeVariant(uint32(0)), true
			}
			return dbus.MakeVariant(pid), true
		case "ControlGroup":
			if s.fault == "wrong cgroup" {
				return dbus.MakeVariant("/foreign.slice/" + unit), true
			}
			return dbus.MakeVariant("/system.slice/" + unit), true
		case "Result":
			return dbus.MakeVariant("success"), true
		case "InvocationID":
			id := make([]byte, 16)
			id[0] = byte(pid)
			if s.fault == "changed invocation" {
				id[15] = 1
			}
			if s.fault == "zero invocation" {
				clear(id)
			}
			return dbus.MakeVariant(id), true
		case "ExecStartEx":
			for _, p := range definitionProperties(d.files, unit, d.directory) {
				if p.Name == key {
					command := p.Value.([]execCommand)[0]
					command.PID = pid
					command.StartRealtime = 1
					command.StartMonotonic = 1
					if s.fault == "manager reloaded" || s.fault == "partial status" {
						command.PID, command.StartRealtime = 0, 0
						if s.fault == "manager reloaded" {
							command.StartMonotonic = 0
						}
					}
					if s.fault == "wrong command" {
						command.Args = []string{"/foreign"}
					}
					return dbus.MakeVariant([]execCommand{command}), true
				}
			}
		}
	}
	for unit, pid := range s.stopped {
		if r.Headers[dbus.FieldPath].Value() != unitPath(unit) {
			continue
		}
		switch {
		case r.Body[1] == "ExecMainPID" && s.fault == "unloaded after stop":
			return dbus.MakeVariant(uint32(0)), true
		case r.Body[1] == "ExecMainPID" && s.fault == "foreign last process":
			return dbus.MakeVariant(pid + 1), true
		case r.Body[1] == "ExecMainPID":
			return dbus.MakeVariant(pid), true
		case r.Body[1] == "MainPID" && s.fault == "main process after stop":
			return dbus.MakeVariant(pid), true
		}
	}
	if s.fault == "wrong stopped command" && len(s.stops) > 0 && r.Headers[dbus.FieldPath].Value() == unitPath(s.stops[0]) && r.Body[1] == "ExecStartEx" {
		for _, p := range definitionProperties(d.files, s.stops[0], d.directory) {
			if p.Name == "ExecStartEx" {
				command := p.Value.([]execCommand)[0]
				command.Args = []string{"/foreign"}
				return dbus.MakeVariant([]execCommand{command}), true
			}
		}
	}
	return dbus.Variant{}, false
}

type startJournal struct {
	bus               *fakeBus
	before            int
	units             []string
	queued, completed []StartReceipt
	refuse            bool
	cancel            context.CancelFunc
}

func (j *startJournal) BeforeStart(_ context.Context, digest, manager string, units []string) error {
	j.before++
	if j.refuse {
		return errors.New("refused")
	}
	if digest != j.bus.definitions.files.SHA256() || manager != j.bus.owner || !slices.Equal(units, []string{j.bus.definitions.files.ContainerdUnitName(), j.bus.definitions.files.UnitName()}) {
		return errors.New("binding mismatch")
	}
	return nil
}
func (j *startJournal) BeforeUnit(_ context.Context, unit string) error {
	j.units = append(j.units, unit)
	j.bus.mu.Lock()
	j.bus.startup.permitted = unit
	j.bus.mu.Unlock()
	return nil
}
func (j *startJournal) Revalidate(ctx context.Context) error { return ctx.Err() }
func (j *startJournal) RecordQueued(_ context.Context, r StartReceipt) error {
	j.queued = append(j.queued, r)
	if j.cancel != nil {
		j.cancel()
	}
	return nil
}
func (j *startJournal) RecordCompleted(_ context.Context, r StartReceipt) error {
	j.completed = append(j.completed, r)
	return nil
}
func startupFixture(t *testing.T) (*LoadedUnits, *fakeBus, *startJournal) {
	t.Helper()
	n, b, j := loadFixture(t)
	l, err := n.loadInstalled(context.Background(), b.definitions.files, j, b.definitions.directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Close)
	b.mu.Lock()
	b.startup = &startBus{running: map[string]uint32{}}
	b.mu.Unlock()
	return l, b, &startJournal{bus: b}
}
func TestStartUnitsCapturesFastJobsAndPinsRunningInvocations(t *testing.T) {
	l, b, j := startupFixture(t)
	running, err := l.StartUnits(context.Background(), j)
	if err != nil {
		t.Fatal(err)
	}
	defer running.Close()
	if j.before != 1 || len(j.units) != 2 || len(j.queued) != 2 || len(j.completed) != 2 {
		t.Fatal("missing durable start stages")
	}
	for i, r := range running.Receipts() {
		if r.JobID == 0 || r.Result != "done" || !r.RunningVerified || r.MainPID <= 1 || len(r.InvocationID) != 32 || r.Unit != j.units[i] {
			t.Fatal("incomplete running receipt")
		}
	}
	if running.Revalidate(context.Background()) != nil {
		t.Fatal("running proof invalid")
	}
	copy := *l
	if _, err := copy.StartUnits(context.Background(), j); err == nil {
		t.Fatal("copied handle replayed start")
	}
	b.mu.Lock()
	b.startup.running[b.definitions.files.UnitName()]++
	b.mu.Unlock()
	if running.Revalidate(context.Background()) == nil {
		t.Fatal("new process retained original invocation proof")
	}
}
func TestStartUnitsRefusesBeforeDispatch(t *testing.T) {
	l, b, j := startupFixture(t)
	j.refuse = true
	if _, err := l.StartUnits(context.Background(), j); err == nil {
		t.Fatal("refusal ignored")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.startup.starts) != 0 {
		t.Fatal("refusal started unit")
	}
}
func TestStartUnitsPreservesAmbiguousAndFailedOutcomes(t *testing.T) {
	for _, fault := range []string{"lost reply", "bad path", "forged signal", "wrong job", "failed job", "missing signal", "zero pid", "zero invocation", "wrong command", "wrong cgroup", "canceled after queue"} {
		t.Run(fault, func(t *testing.T) {
			l, b, j := startupFixture(t)
			b.mu.Lock()
			b.startup.fault = fault
			b.mu.Unlock()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if fault == "lost reply" || fault == "missing signal" {
				b.mu.Lock()
				b.startup.afterDispatch = func() { time.AfterFunc(100*time.Millisecond, cancel) }
				b.mu.Unlock()
			}
			if fault == "canceled after queue" {
				j.cancel = cancel
			}
			if proof, err := l.StartUnits(ctx, j); err == nil || proof != nil {
				t.Fatal("unsafe startup accepted")
			}
			b.mu.Lock()
			count := len(b.startup.starts)
			b.mu.Unlock()
			if count != 1 {
				t.Fatal("failed startup continued or never dispatched", count)
			}
			if fault != "lost reply" && fault != "bad path" && fault != "forged signal" && len(j.queued) != 1 {
				t.Fatal("known job receipt lost")
			}
			if fault == "failed job" && (len(j.completed) != 1 || j.completed[0].Result != "failed") {
				t.Fatal("failed provider outcome lost")
			}
			if _, err := l.StartUnits(context.Background(), j); err == nil {
				t.Fatal("ambiguous dispatch retried")
			}
		})
	}
}
