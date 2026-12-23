// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostsystemd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"regexp"
	"slices"
	"sync/atomic"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostsession"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

type RunnerSpec struct {
	stack, bundle, key, operation, digest string
	expires                               time.Time
}

var runnerHash = regexp.MustCompile(`^[0-9a-f]{64}$`)
var runnerOperation = regexp.MustCompile(`^op-[0-9a-f]{16}$`)

// NewRunnerSpec has no executable/argument escape hatch. It only describes the
// fixed runner in the independently verified installed release directory.
func NewRunnerSpec(stack, bundle, key, operation string, expires, now time.Time) (RunnerSpec, error) {
	if filepath.Dir(stack) != "/opt" || filepath.Clean(stack) != stack || !hostlayout.ValidStackName(filepath.Base(stack)) || !runnerHash.MatchString(bundle) || !runnerHash.MatchString(key) || !runnerOperation.MatchString(operation) || now.IsZero() || expires.Location() != time.UTC || expires.Nanosecond() != 0 || !expires.After(now) || expires.Sub(now) > hostsession.MaxDuration {
		return RunnerSpec{}, errManager
	}
	raw, _ := json.Marshal([]string{stack, bundle, key, operation, expires.Format(time.RFC3339)})
	sum := sha256.Sum256(raw)
	return RunnerSpec{stack, bundle, key, operation, hex.EncodeToString(sum[:]), expires}, nil
}
func (s RunnerSpec) SHA256() string { return s.digest }
func (s RunnerSpec) Unit() string {
	return filepath.Base(s.stack) + "-runner-" + s.operation + ".service"
}
func (s RunnerSpec) command() execCommand {
	binary := filepath.Join(s.stack, ".release-"+s.bundle, "ctrldb-run")
	return execCommand{Path: binary, Args: []string{binary, "initialize", "--stack", s.stack, "--session-key-sha256", s.key, "--connect-controller"}, Flags: []string{}}
}

type RunnerLaunch struct {
	runtimeUSec uint64
	client      *Client
	spec        RunnerSpec
	paths       []string
	attempted   *atomic.Bool
}
type RunnerStartReceipt struct {
	Schema          string    `json:"schema"`
	RunnerSHA256    string    `json:"runnerSHA256"`
	Manager         string    `json:"manager"`
	Unit            string    `json:"unit"`
	JobPath         string    `json:"jobPath"`
	JobID           uint32    `json:"jobId"`
	Result          string    `json:"result,omitempty"`
	MainPID         uint32    `json:"mainPid,omitempty"`
	InvocationID    string    `json:"invocationId,omitempty"`
	RunningVerified bool      `json:"runningVerified"`
	ObservedAt      time.Time `json:"observedAt"`
}

// RunnerStartAuthority must revalidate the original enrolled input, release
// bytes, host identity and listener custody. BeforeRunner durably records the
// exact spec, manager and unit before dispatch; receipt methods preserve known
// effects even after parent cancellation. None may authorize a retry.
type RunnerStartAuthority interface {
	BeforeRunner(context.Context, string, string, string) error
	Revalidate(context.Context) error
	RecordRunnerQueued(context.Context, RunnerStartReceipt) error
	RecordRunnerCompleted(context.Context, RunnerStartReceipt) error
}
type RunningRunner struct {
	launch  *RunnerLaunch
	receipt RunnerStartReceipt
}

func (r *RunningRunner) Receipt() RunnerStartReceipt {
	if r == nil {
		return RunnerStartReceipt{}
	}
	return r.receipt
}

func (c *Client) DiscoverRunner(ctx context.Context, spec RunnerSpec) (*RunnerLaunch, error) {
	if spec.digest == "" || !time.Now().Before(spec.expires) {
		return nil, errManager
	}
	paths, err := c.discover(ctx, []string{spec.Unit()})
	if err != nil || verifyUnitFiles(ctx, paths, []string{spec.Unit()}) != nil {
		return nil, errManager
	}
	launch := &RunnerLaunch{client: c, spec: spec, paths: paths, attempted: &atomic.Bool{}}
	if launch.revalidate(ctx) != nil {
		return nil, errManager
	}
	return launch, nil
}
func (l *RunnerLaunch) revalidate(ctx context.Context) error {
	if l == nil || l.client == nil || l.spec.digest == "" || !time.Now().Before(l.spec.expires) {
		return errManager
	}
	paths, err := l.client.discover(ctx, []string{l.spec.Unit()})
	if err != nil || !slices.Equal(paths, l.paths) || verifyUnitFiles(ctx, paths, []string{l.spec.Unit()}) != nil {
		return errManager
	}
	return nil
}

type transientProperty struct {
	Name  string
	Value dbus.Variant
}
type transientCommand struct {
	Path          string
	Args          []string
	IgnoreFailure bool
}
type transientAux struct {
	Name       string
	Properties []transientProperty
}

func (s RunnerSpec) properties() []unitProperty {
	svc := service + ".Service"
	return []unitProperty{
		{svc, "Type", "exec"}, {svc, "User", "root"}, {svc, "Group", "root"}, {svc, "DynamicUser", false},
		{svc, "Restart", "no"}, {svc, "RemainAfterExit", true}, {svc, "KillMode", "control-group"},
		{svc, "UMask", uint32(0077)}, {svc, "LimitCORE", uint64(0)}, {svc, "LimitCORESoft", uint64(0)},
		{svc, "TimeoutStartUSec", uint64(30000000)}, {svc, "TimeoutStopUSec", uint64(10000000)},
		{svc, "StandardInput", "null"}, {svc, "StandardOutput", "null"}, {svc, "StandardError", "journal"},
		{svc, "Environment", []string{"PATH=/usr/bin:/usr/sbin"}}, {svc, "EnvironmentFiles", []environmentFile{}},
		{svc, "PassEnvironment", []string{}}, {svc, "PAMName", ""}, {svc, "RootDirectory", ""}, {svc, "RootImage", ""},
	}
}

// Start uses a single StartTransientUnit(mode=fail). Failure never retries,
// stops a process, resets a failed unit, or removes its forensic state.
func (l *RunnerLaunch) Start(parent context.Context, a RunnerStartAuthority) (*RunningRunner, error) {
	if l == nil || parent == nil || a == nil || l.attempted == nil || !l.attempted.CompareAndSwap(false, true) {
		return nil, errManager
	}
	if l.revalidate(parent) != nil || a.Revalidate(parent) != nil {
		return nil, errManager
	}
	c := l.client
	ctx, cancel := context.WithDeadline(parent, l.spec.expires)
	defer cancel()
	ctx, timeoutCancel := context.WithTimeout(ctx, 30*time.Second)
	defer timeoutCancel()
	owner := c.state.owner.Load().(string)
	if a.BeforeRunner(ctx, l.spec.digest, owner, l.spec.Unit()) != nil || l.revalidate(ctx) != nil || a.Revalidate(ctx) != nil {
		return nil, errManager
	}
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
	if c.verifyOwner(ctx, false) != nil || c.checkEnvironment(ctx) != nil {
		return nil, errManager
	}
	feed := &jobFeed{units: []string{l.spec.Unit()}, events: make(chan jobEvent, 8)}
	if !c.state.jobs.CompareAndSwap(nil, feed) {
		return nil, errManager
	}
	rule := "type='signal',sender='" + owner + "',path='/org/freedesktop/systemd1',interface='" + manager + "',member='JobRemoved',arg2='" + l.spec.Unit() + "'"
	call := c.busCall(ctx, "AddMatch", rule)
	if call.Err != nil || len(call.Body) != 0 {
		return nil, errManager
	}
	obj := c.state.conn.Object(owner, managerPath)
	call = obj.CallWithContext(ctx, manager+".Subscribe", dbus.FlagNoAutoStart)
	if call.Err != nil || len(call.Body) != 0 {
		return nil, errManager
	}
	if a.Revalidate(ctx) != nil || c.verifyOwner(ctx, false) != nil || c.checkEnvironment(ctx) != nil {
		return nil, errManager
	}
	var properties []transientProperty
	for _, p := range l.spec.properties() {
		properties = append(properties, transientProperty{p.Name, dbus.MakeVariant(p.Value)})
	}
	command := l.spec.command()
	remaining := time.Until(l.spec.expires)
	if remaining <= 0 || remaining > hostsession.MaxDuration {
		return nil, errManager
	}
	l.runtimeUSec = uint64(remaining / time.Microsecond)
	properties = append(properties, transientProperty{"ExecStart", dbus.MakeVariant([]transientCommand{{command.Path, command.Args, false}})}, transientProperty{"RuntimeMaxUSec", dbus.MakeVariant(l.runtimeUSec)})
	if ctx.Err() != nil || !time.Now().Before(l.spec.expires) {
		return nil, errManager
	}
	var job dbus.ObjectPath
	if obj.CallWithContext(ctx, manager+".StartTransientUnit", dbus.FlagNoAutoStart, l.spec.Unit(), "fail", properties, []transientAux{}).Store(&job) != nil || jobID(job) == 0 || c.state.untrusted.Load() {
		return nil, errManager
	}
	receipt := RunnerStartReceipt{Schema: "HostRunnerStartV1", RunnerSHA256: l.spec.digest, Manager: owner, Unit: l.spec.Unit(), JobPath: string(job), JobID: jobID(job), ObservedAt: walltime.Now()}
	if recordRunner(ctx, a, receipt, false) != nil {
		return nil, errManager
	}
	event, err := waitStartJob(ctx, c, feed, StartReceipt{Unit: receipt.Unit, JobPath: receipt.JobPath, JobID: receipt.JobID})
	if err != nil {
		return nil, errManager
	}
	receipt.Result = event.result
	if event.result == "done" {
		receipt.MainPID, receipt.InvocationID, err = l.running(ctx)
	}
	receipt.RunningVerified = event.result == "done" && err == nil
	receipt.ObservedAt = walltime.Now()
	if recordRunner(ctx, a, receipt, true) != nil || !receipt.RunningVerified || a.Revalidate(ctx) != nil {
		return nil, errManager
	}
	pid, invocation, err := l.running(ctx)
	if err != nil || pid != receipt.MainPID || invocation != receipt.InvocationID {
		return nil, errManager
	}
	good = true
	return &RunningRunner{l, receipt}, nil
}
func recordRunner(ctx context.Context, a RunnerStartAuthority, r RunnerStartReceipt, complete bool) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	if complete {
		return a.RecordRunnerCompleted(ctx, r)
	}
	return a.RecordRunnerQueued(ctx, r)
}
func (l *RunnerLaunch) running(ctx context.Context) (uint32, string, error) {
	fail := func() (uint32, string, error) { return 0, "", errManager }
	c := l.client
	obj := c.state.conn.Object(c.state.owner.Load().(string), unitPath(l.spec.Unit()))
	get := func(iface, key string) (dbus.Variant, error) {
		var v dbus.Variant
		err := obj.CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", dbus.FlagNoAutoStart, iface, key).Store(&v)
		return v, err
	}
	unit, svc := service+".Unit", service+".Service"
	checks := append(l.spec.properties(), []unitProperty{{svc, "RuntimeMaxUSec", l.runtimeUSec}, {unit, "FragmentPath", "/run/systemd/transient/" + l.spec.Unit()}, {unit, "UnitFileState", "transient"}, {unit, "SourcePath", ""}, {unit, "Following", ""}, {unit, "Job", unitJob{0, dbus.ObjectPath("/")}}, {unit, "Id", l.spec.Unit()}, {unit, "Names", []string{l.spec.Unit()}}, {unit, "Transient", true}, {unit, "DropInPaths", []string{}}, {unit, "ActiveState", "active"}, {unit, "SubState", "running"}, {svc, "ControlGroup", "/system.slice/" + l.spec.Unit()}, {svc, "Result", "success"}, {svc, "ControlPID", uint32(0)}}...)
	for _, name := range []string{"ExecConditionEx", "ExecStartPreEx", "ExecStartPostEx", "ExecStopEx", "ExecStopPostEx", "ExecReloadEx"} {
		checks = append(checks, unitProperty{svc, name, []execCommand{}})
	}
	for _, p := range checks {
		v, err := get(p.Interface, p.Name)
		if err != nil || !matchesProperty(v, p.Value) || c.state.untrusted.Load() {
			return fail()
		}
	}
	p, err := get(svc, "MainPID")
	if err != nil {
		return fail()
	}
	pid, ok := p.Value().(uint32)
	if !ok || pid <= 1 {
		return fail()
	}
	v, err := get(unit, "InvocationID")
	if err != nil {
		return fail()
	}
	raw, ok := v.Value().([]byte)
	if !ok {
		return fail()
	}
	inv := invocationHex(raw)
	if inv == "" {
		return fail()
	}
	v, err = get(svc, "ExecStartEx")
	var commands []execCommand
	if err != nil || v.Signature() != dbus.SignatureOf(commands) || v.Store(&commands) != nil || len(commands) != 1 {
		return fail()
	}
	command, want := commands[0], l.spec.command()
	if command.Path != want.Path || !slices.Equal(command.Args, want.Args) || len(command.Flags) != 0 || command.PID != pid || command.StartRealtime == 0 || command.StartMonotonic == 0 || command.ExitRealtime != 0 || command.ExitMonotonic != 0 || command.Code != 0 || command.Status != 0 {
		return fail()
	}
	for _, name := range []string{"MainPID", "ExecMainPID"} {
		v, err = get(svc, name)
		if err != nil || !matchesProperty(v, pid) {
			return fail()
		}
	}
	v, err = get(unit, "InvocationID")
	if err != nil {
		return fail()
	}
	raw, ok = v.Value().([]byte)
	if !ok || invocationHex(raw) != inv || ctx.Err() != nil || !time.Now().Before(l.spec.expires) || c.state.untrusted.Load() || c.checkEnvironment(ctx) != nil || c.verifyOwner(ctx, false) != nil {
		return fail()
	}
	return pid, inv, nil
}
func (r *RunningRunner) Revalidate(ctx context.Context) error {
	if r == nil || r.launch == nil || ctx == nil {
		return errManager
	}
	c := r.launch.client
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	select {
	case c.state.gate <- struct{}{}:
		defer func() { <-c.state.gate }()
	case <-ctx.Done():
		return errManager
	}
	pid, inv, err := r.launch.running(ctx)
	if err != nil || pid != r.receipt.MainPID || inv != r.receipt.InvocationID {
		return errManager
	}
	return nil
}
