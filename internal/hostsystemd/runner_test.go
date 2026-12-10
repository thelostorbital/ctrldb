// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostsystemd

import (
	"context"
	"errors"
	"github.com/godbus/dbus/v5"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostsession"
)

type runnerBus struct {
	runtimeUSec                    uint64
	spec                           RunnerSpec
	fault                          string
	started, permitted, subscribed bool
	pid                            uint32
	count                          int
}

func (s *runnerBus) reply(t *testing.T, b *fakeBus, r, m *dbus.Message, method string) (*dbus.Message, bool) {
	t.Helper()
	done := func() (*dbus.Message, bool) {
		m.Headers[dbus.FieldSender] = dbus.MakeVariant(b.owner)
		if method == "AddMatch" {
			m.Headers[dbus.FieldSender] = dbus.MakeVariant(busName)
		}
		m.Headers[dbus.FieldSignature] = dbus.MakeVariant(dbus.SignatureOf(m.Body...))
		return m, true
	}
	switch method {
	case "ListUnitFilesByPatterns":
		if len(r.Body) != 2 {
			t.Fatal("unbounded runner discovery")
		}
		names, ok := r.Body[1].([]string)
		if !ok || len(names) != 1 || names[0] != s.spec.Unit() {
			t.Fatal("wrong runner namespace")
		}
		files := []unitFile{}
		if b.installed {
			files = append(files, unitFile{"/etc/systemd/system/" + s.spec.Unit(), "disabled"})
		}
		m.Body = []any{files}
		return done()
	case "AddMatch":
		if len(r.Body) != 1 || !strings.Contains(r.Body[0].(string), "arg2='"+s.spec.Unit()+"'") {
			t.Fatal("unbounded runner match")
		}
		m.Headers[dbus.FieldSender] = dbus.MakeVariant(busName)
		return done()
	case "Subscribe":
		s.subscribed = true
		return done()
	case "StartTransientUnit":
		if !s.permitted || !s.subscribed || len(r.Body) != 4 || r.Body[0] != s.spec.Unit() || r.Body[1] != "fail" {
			t.Fatal("unauthorized or replacing start")
		}
		var properties []transientProperty
		if dbus.Store([]any{r.Body[2]}, &properties) != nil {
			t.Fatal("invalid property wire shape")
		}
		values := map[string]dbus.Variant{}
		for _, p := range properties {
			if _, exists := values[p.Name]; exists {
				t.Fatal("duplicate property")
			}
			values[p.Name] = p.Value
		}
		var commands []transientCommand
		if values["ExecStart"].Store(&commands) != nil || len(commands) != 1 || commands[0].Path != s.spec.command().Path || commands[0].IgnoreFailure {
			t.Fatal("arbitrary or ignored executable")
		}
		if !matchesProperty(values["Restart"], "no") || !matchesProperty(values["User"], "root") || !matchesProperty(values["UMask"], uint32(0077)) {
			t.Fatal("unsafe transient properties")
		}
		runtime, ok := values["RuntimeMaxUSec"].Value().(uint64)
		if !ok || runtime == 0 || runtime > uint64(30*time.Minute/time.Microsecond) {
			t.Fatal("unbounded runner lifetime")
		}
		s.runtimeUSec = runtime
		s.count++
		s.started = true
		s.pid = 321
		if s.fault == "lost reply" {
			return nil, true
		}
		job := dbus.ObjectPath("/org/freedesktop/systemd1/job/44")
		m.Body = []any{job}
		if s.fault == "bad job" {
			m.Body = []any{dbus.ObjectPath("/foreign")}
			return done()
		}
		result := "done"
		if s.fault == "failed job" {
			result = "failed"
		}
		sender := b.owner
		if s.fault == "forged signal" {
			sender = ":1.999"
		}
		signal := &dbus.Message{Type: dbus.TypeSignal, Headers: map[dbus.HeaderField]dbus.Variant{dbus.FieldPath: dbus.MakeVariant(managerPath), dbus.FieldInterface: dbus.MakeVariant(manager), dbus.FieldMember: dbus.MakeVariant("JobRemoved"), dbus.FieldSender: dbus.MakeVariant(sender), dbus.FieldDestination: dbus.MakeVariant(":1.400")}, Body: []any{uint32(44), job, s.spec.Unit(), result}}
		signal.Headers[dbus.FieldSignature] = dbus.MakeVariant(dbus.SignatureOf(signal.Body...))
		b.pendingSignals = append(b.pendingSignals, signal)
		return done()
	case "Get":
		if len(r.Body) != 2 || r.Body[0] == manager {
			return m, false
		}
		if !s.started || r.Headers[dbus.FieldPath].Value() != unitPath(s.spec.Unit()) {
			t.Fatal("unexpected runner property read")
		}
		key := r.Body[1].(string)
		value := s.property(t, key)
		m.Body = []any{dbus.MakeVariant(value)}
		return done()
	}
	return m, false
}
func (s *runnerBus) property(t *testing.T, key string) any {
	t.Helper()
	if s.fault == "wrong lifetime" && key == "RuntimeMaxUSec" {
		return uint64(0)
	}
	if s.fault == "wrong restart" && key == "Restart" {
		return "always"
	}
	for _, p := range s.spec.properties() {
		if p.Name == key {
			return p.Value
		}
	}
	switch key {
	case "RuntimeMaxUSec":
		return s.runtimeUSec
	case "FragmentPath":
		return "/run/systemd/transient/" + s.spec.Unit()
	case "UnitFileState":
		return "transient"
	case "SourcePath", "Following":
		return ""
	case "Job":
		return unitJob{0, dbus.ObjectPath("/")}
	case "Id":
		return s.spec.Unit()
	case "Names":
		return []string{s.spec.Unit()}
	case "Transient":
		return true
	case "DropInPaths":
		return []string{}
	case "ActiveState":
		return "active"
	case "SubState":
		return "running"
	case "Result":
		return "success"
	case "ControlGroup":
		return "/system.slice/" + s.spec.Unit()
	case "ControlPID":
		return uint32(0)
	case "MainPID", "ExecMainPID":
		if s.fault == "zero pid" {
			return uint32(0)
		}
		return s.pid
	case "InvocationID":
		raw := make([]byte, 16)
		raw[0] = 1
		if s.fault == "changed invocation" {
			raw[0] = 2
		}
		return raw
	case "ExecStartEx":
		v := s.spec.command()
		v.PID = s.pid
		v.StartRealtime = 1
		v.StartMonotonic = 1
		if s.fault == "wrong command" {
			v.Args = []string{"foreign"}
		}
		return []execCommand{v}
	case "ExecConditionEx", "ExecStartPreEx", "ExecStartPostEx", "ExecStopEx", "ExecStopPostEx", "ExecReloadEx":
		return []execCommand{}
	default:
		t.Fatal("unexpected property", key)
		return ""
	}
}

type runnerJournal struct {
	bus               *fakeBus
	refuse            bool
	queued, completed []RunnerStartReceipt
	cancel            context.CancelFunc
}

func (j *runnerJournal) BeforeRunner(ctx context.Context, digest, manager, unit string) error {
	if j.refuse {
		return errors.New("refused")
	}
	j.bus.mu.Lock()
	defer j.bus.mu.Unlock()
	if digest != j.bus.runner.spec.SHA256() || manager != j.bus.owner || unit != j.bus.runner.spec.Unit() {
		return errors.New("wrong authority binding")
	}
	j.bus.runner.permitted = true
	return ctx.Err()
}
func (j *runnerJournal) Revalidate(ctx context.Context) error { return ctx.Err() }
func (j *runnerJournal) RecordRunnerQueued(_ context.Context, r RunnerStartReceipt) error {
	j.queued = append(j.queued, r)
	if j.cancel != nil {
		j.cancel()
	}
	return nil
}
func (j *runnerJournal) RecordRunnerCompleted(_ context.Context, r RunnerStartReceipt) error {
	j.completed = append(j.completed, r)
	j.bus.mu.Lock()
	if j.bus.runner.fault == "drift after journal" {
		j.bus.runner.pid++
	}
	j.bus.mu.Unlock()
	return nil
}
func runnerFixture(t *testing.T) (*RunnerLaunch, *fakeBus, *runnerJournal) {
	t.Helper()
	b := defaultBus(t)
	spec, err := NewRunnerSpec("/opt/ctrldb-example", strings.Repeat("a", 64), strings.Repeat("b", 64), "op-0123456789abcdef", time.Now().UTC().Add(5*time.Minute).Truncate(time.Second), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	b.runner = &runnerBus{spec: spec}
	c := openFixture(t, b)
	l, err := c.DiscoverRunner(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	return l, b, &runnerJournal{bus: b}
}
func TestRunnerLaunchRecordsAndPinsInvocation(t *testing.T) {
	l, b, j := runnerFixture(t)
	running, err := l.Start(context.Background(), j)
	if err != nil {
		t.Fatal(err)
	}
	r := running.Receipt()
	if len(j.queued) != 1 || len(j.completed) != 1 || r.MainPID != 321 || !r.RunningVerified || r.InvocationID == "" {
		t.Fatal("missing runner evidence")
	}
	if running.Revalidate(context.Background()) != nil {
		t.Fatal("original invocation rejected")
	}
	copy := *l
	if _, err := copy.Start(context.Background(), j); err == nil {
		t.Fatal("copied handle replayed")
	}
	b.mu.Lock()
	b.runner.fault = "changed invocation"
	b.mu.Unlock()
	if running.Revalidate(context.Background()) == nil {
		t.Fatal("replacement invocation admitted")
	}
}
func TestRunnerLaunchRefusalDoesNotStart(t *testing.T) {
	for _, fault := range []string{"authority", "existing unit", "filesystem override", "environment", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			l, b, j := runnerFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			b.mu.Lock()
			switch fault {
			case "authority":
				j.refuse = true
			case "existing unit":
				b.loaded = true
			case "environment":
				b.environment = []string{"LD_PRELOAD=/foreign"}
			case "canceled":
				cancel()
			}
			b.mu.Unlock()
			if fault == "filesystem override" {
				if err := os.Mkdir(b.paths[0]+"/service.d", 0700); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := l.Start(ctx, j); err == nil {
				t.Fatal("unsafe launch accepted")
			}
			b.mu.Lock()
			defer b.mu.Unlock()
			if b.runner.count != 0 {
				t.Fatal("refusal dispatched")
			}
		})
	}
}
func TestRunnerLaunchPreservesFailedOrAmbiguousAttempt(t *testing.T) {
	for _, fault := range []string{"lost reply", "bad job", "failed job", "forged signal", "wrong command", "zero pid", "wrong restart", "wrong lifetime", "drift after journal", "cancel after queue"} {
		t.Run(fault, func(t *testing.T) {
			l, b, j := runnerFixture(t)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			b.mu.Lock()
			b.runner.fault = fault
			b.mu.Unlock()
			if fault == "cancel after queue" {
				j.cancel = cancel
			}
			if proof, err := l.Start(ctx, j); err == nil || proof != nil {
				t.Fatal("unverified startup accepted")
			}
			b.mu.Lock()
			count := b.runner.count
			b.mu.Unlock()
			if count != 1 {
				t.Fatal("incorrect dispatch count", count)
			}
			if _, err := l.Start(context.Background(), j); err == nil {
				t.Fatal("ambiguous start retried")
			}
			if fault == "failed job" && (len(j.completed) != 1 || j.completed[0].Result != "failed") {
				t.Fatal("failed outcome lost")
			}
		})
	}
}

func TestRunnerSpecRejectsUnboundedOrForeignInput(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	for _, fault := range []string{"stack", "bundle", "key", "operation", "expired", "unbounded", "subsecond", "zero clock"} {
		stack, bundle, key, operation := "/opt/ctrldb-example", strings.Repeat("a", 64), strings.Repeat("b", 64), "op-0123456789abcdef"
		clock, expires := now, now.Add(time.Minute)
		switch fault {
		case "stack":
			stack = "/tmp/foreign"
		case "bundle":
			bundle = "../foreign"
		case "key":
			key = strings.Repeat("B", 64)
		case "operation":
			operation = "shell;command"
		case "expired":
			expires = now
		case "unbounded":
			expires = now.Add(hostsession.MaxDuration + time.Second)
		case "subsecond":
			expires = expires.Add(time.Nanosecond)
		case "zero clock":
			clock = time.Time{}
		}
		if _, err := NewRunnerSpec(stack, bundle, key, operation, expires, clock); err == nil {
			t.Fatal("invalid runner spec accepted", fault)
		}
	}
}
