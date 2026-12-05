// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostsystemd

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
)

// ObservedEngine observes the existing running services without reconstructing a
// provisioning/start capability. It retains the current invocation and process
// descriptors. The caller must separately prove host, volume, socket-directory
// custody and fresh maintenance ownership before authorizing container changes.
// The engine must remain disabled for direct boot: only the separately
// verified boot coordinator may start it. Do not copy this handle after use.
type ObservedEngine struct {
	mu            sync.Mutex
	namespace     Namespace
	files         host.EngineFiles
	directory     string
	identities    map[string]os.FileInfo
	invocations   []engineInvocation
	runtime       processObservation
	processes     []processObservation
	stopAttempted atomic.Bool
	closed        bool
}

type engineInvocation struct {
	unit       string
	pid        uint32
	invocation string
}

// Full provenance checks hash the pinned runtime in addition to bounded bus
// reads. The caller's maintenance/ownership deadline always takes precedence.
const observedEngineTimeout = 2 * time.Minute

// InspectRunningEngine performs reads only. It never loads, references, starts,
// enables or repairs a unit. installed remains caller-owned; Close closes the
// retained process descriptors and bus connection, not installed itself.
func (c *Client) InspectRunningEngine(ctx context.Context, files host.EngineFiles, installed *hostruntime.Installation) (*ObservedEngine, error) {
	if installed == nil || installed.SHA256() != files.RuntimeSHA256() {
		return nil, errManager
	}
	return c.inspectRunningEngine(ctx, files, "/etc/systemd/system", installed, func(ctx context.Context, pid uint32, binary string, args []string, cgroup string) (processObservation, error) {
		return installed.ObserveProcess(ctx, pid, binary, args, cgroup)
	})
}

func (c *Client) inspectRunningEngine(ctx context.Context, files host.EngineFiles, directory string, runtime processObservation, observe func(context.Context, uint32, string, []string, string) (processObservation, error)) (*ObservedEngine, error) {
	if ctx == nil || ctx.Err() != nil || c == nil || c.state == nil || c.state.conn == nil || files.SHA256() == "" || runtime == nil || observe == nil {
		return nil, errManager
	}
	ctx, cancel := context.WithTimeout(ctx, observedEngineTimeout)
	defer cancel()
	e := &ObservedEngine{namespace: Namespace{client: c, digest: files.SHA256(), names: []string{files.ContainerdUnitName(), files.UnitName()}}, files: files, directory: directory, runtime: runtime, identities: map[string]os.FileInfo{}}
	good := false
	defer func() {
		if !good {
			e.Close()
		}
	}()
	select {
	case c.state.gate <- struct{}{}:
		defer func() { <-c.state.gate }()
	case <-ctx.Done():
		return nil, errManager
	}
	if c.verifyOwner(ctx, false) != nil || runtime.Revalidate(ctx) != nil {
		return nil, errManager
	}
	var paths dbus.Variant
	if c.state.conn.Object(c.state.owner.Load().(string), managerPath).CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", dbus.FlagNoAutoStart, manager, "UnitPath").Store(&paths) != nil {
		return nil, errManager
	}
	var ok bool
	e.namespace.paths, ok = paths.Value().([]string)
	if !ok || !validPaths(e.namespace.paths) || e.namespace.installedState(ctx, files, directory) != nil {
		return nil, errManager
	}
	for _, name := range []string{files.ContainerdUnitName(), files.UnitName()} {
		path := filepath.Join(directory, name)
		info, err := os.Lstat(path)
		if err != nil {
			return nil, errManager
		}
		e.identities[path] = info
	}
	for _, unit := range e.namespace.names {
		pid, invocation, err := checkRunningDefinition(ctx, c, files, unit, directory)
		if err != nil {
			return nil, errManager
		}
		e.invocations = append(e.invocations, engineInvocation{unit, pid, invocation})
	}
	if e.check(ctx, false) != nil {
		return nil, errManager
	}
	for _, invocation := range e.invocations {
		var expected execCommand
		for _, p := range definitionProperties(files, invocation.unit, directory) {
			if p.Name == "ExecStartEx" {
				expected = p.Value.([]execCommand)[0]
			}
		}
		process, err := observe(ctx, invocation.pid, expected.Path, expected.Args, "/system.slice/"+invocation.unit)
		if process != nil {
			e.processes = append(e.processes, process)
		}
		if err != nil || process == nil || process.Revalidate(ctx) != nil || e.check(ctx, false) != nil {
			return nil, errManager
		}
	}
	if e.check(ctx, true) != nil {
		return nil, errManager
	}
	good = true
	return e, nil
}

// Caller holds the bus gate and, after construction, e.mu.
func (e *ObservedEngine) check(ctx context.Context, processes bool) error {
	if e.closed || ctx.Err() != nil || len(e.invocations) != 2 || len(e.identities) != 2 || e.runtime.Revalidate(ctx) != nil || e.namespace.installedState(ctx, e.files, e.directory) != nil {
		return errManager
	}
	for path, identity := range e.identities {
		current, err := os.Lstat(path)
		if err != nil || !os.SameFile(identity, current) || identity.Mode() != current.Mode() {
			return errManager
		}
	}
	for i, original := range e.invocations {
		pid, invocation, err := checkRunningDefinition(ctx, e.namespace.client, e.files, original.unit, e.directory)
		if err != nil || original.unit != e.namespace.names[i] || pid != original.pid || invocation != original.invocation {
			return errManager
		}
	}
	if processes && len(e.processes) != 2 {
		return errManager
	}
	for _, p := range e.processes {
		if p.Revalidate(ctx) != nil {
			return errManager
		}
	}
	if ctx.Err() != nil || e.runtime.Revalidate(ctx) != nil || e.namespace.client.verifyOwner(ctx, false) != nil {
		return errManager
	}
	return nil
}

func (e *ObservedEngine) Revalidate(ctx context.Context) error {
	if e == nil || ctx == nil {
		return errManager
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || e.namespace.client == nil {
		return errManager
	}
	ctx, cancel := context.WithTimeout(ctx, observedEngineTimeout)
	defer cancel()
	c := e.namespace.client
	select {
	case c.state.gate <- struct{}{}:
		defer func() { <-c.state.gate }()
	case <-ctx.Done():
		return errManager
	}
	if e.check(ctx, true) != nil {
		e.closed = true
		e.closeResources()
		return errManager
	}
	return nil
}

func (e *ObservedEngine) Close() {
	if e == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.closed {
		e.closed = true
		e.closeResources()
	}
}
func (e *ObservedEngine) closeResources() {
	for _, p := range e.processes {
		p.Close()
	}
	e.namespace.client.Close()
}

// OpenEngine brackets a non-reconnecting, kernel-authenticated Docker socket
// connection with current systemd/proc checks. It grants no mutation authority.
func (e *ObservedEngine) OpenEngine(ctx context.Context) (*hostdocker.Client, error) {
	var client *hostdocker.Client
	err := e.connectEngine(ctx, func(ctx context.Context, socket string, pid uint32) (enginePeer, error) {
		var err error
		client, err = hostdocker.Open(ctx, socket, pid)
		return client, err
	})
	if err != nil {
		return nil, err
	}
	return client, nil
}
func (e *ObservedEngine) connectEngine(ctx context.Context, connect func(context.Context, string, uint32) (enginePeer, error)) error {
	if connect == nil || e.Revalidate(ctx) != nil {
		return errManager
	}
	pid := e.invocations[1].pid
	peer, err := connect(ctx, e.files.Socket(), pid)
	if err != nil || peer == nil || peer.PeerPID() != pid || e.Revalidate(ctx) != nil || ctx.Err() != nil {
		if peer != nil {
			peer.Close()
		}
		e.Close()
		return errManager
	}
	return nil
}
