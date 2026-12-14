// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostlock"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

// All native host actors use the same kernel-owned name. It is deliberately
// independent of caller input, manifests and operation IDs. The supported host
// runs these actors in the same Linux network namespace. Binding is exclusive;
// no requests are accepted and no socket file is created or removed.
const automationGateAddress = "@ctrldb-host-automation-v1"

type automationGate struct {
	mu       sync.Mutex
	listener *net.UnixListener
}

// Host actors start on independent timers: the health timer fires every five
// minutes and the daily backup at a configured clock time, so both can start in
// the same second (live attempt 154: the 22:45 backup was refused because the
// health canary held the gate for about three seconds). An actor therefore
// waits, bounded by its context, while another actor holds the gate. The bound
// covers the longest gated work, a PBM backup dispatch.
const (
	automationGateWait = hostmongo.PBMBackupDispatchWindow + 30*time.Second
	automationGatePoll = 250 * time.Millisecond
)

func acquireAutomationGate(ctx context.Context) (*automationGate, error) {
	if runtime.GOOS != "linux" {
		return nil, hostlock.ErrUnavailable
	}
	return waitAutomationGate(ctx, automationGateAddress, automationGateWait, automationGatePoll)
}

// waitAutomationGate retries only while the address is held by another actor.
// Any other bind failure, cancellation or the end of the wait refuses.
func waitAutomationGate(ctx context.Context, address string, wait, poll time.Duration) (*automationGate, error) {
	if ctx == nil || ctx.Err() != nil || wait <= 0 || poll <= 0 {
		return nil, hostlock.ErrUnavailable
	}
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	for {
		gate, err := listenAutomationGate(ctx, address)
		if err == nil || !errors.Is(err, errAutomationGateHeld) {
			return gate, err
		}
		select {
		case <-ctx.Done():
			return nil, hostlock.ErrUnavailable
		case <-deadline.C:
			return nil, hostlock.ErrUnavailable
		case <-time.After(poll):
		}
	}
}

// errAutomationGateHeld wraps hostlock.ErrUnavailable so existing callers keep
// treating contention as unavailability.
var errAutomationGateHeld = fmt.Errorf("automation gate held by another actor: %w", hostlock.ErrUnavailable)

// The separate address argument permits portable socket-contention tests.
// Production always uses the fixed Linux abstract socket above.
func listenAutomationGate(ctx context.Context, address string) (*automationGate, error) {
	if ctx == nil || ctx.Err() != nil || address == "" {
		return nil, hostlock.ErrUnavailable
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: address, Net: "unix"})
	if errors.Is(err, syscall.EADDRINUSE) {
		return nil, errAutomationGateHeld
	}
	if err != nil {
		return nil, hostlock.ErrUnavailable
	}
	gate := &automationGate{listener: listener}
	if ctx.Err() != nil {
		_ = gate.close()
		return nil, hostlock.ErrUnavailable
	}
	return gate, nil
}

func (g *automationGate) check(ctx context.Context) error {
	if g == nil || ctx == nil || ctx.Err() != nil {
		return hostlock.ErrUnavailable
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.listener == nil {
		return hostlock.ErrUnavailable
	}
	return nil
}

func (g *automationGate) close() error {
	if g == nil {
		return hostlock.ErrUnavailable
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.listener == nil {
		return nil
	}
	err := g.listener.Close()
	g.listener = nil
	if err != nil {
		return hostlock.ErrUnavailable
	}
	return nil
}

// The cloud observation is made only after acquiring the local gate. A
// controller must hold the cloud lock, then pass the same host gate and prove
// PBM quiescence before mutating. Thus even an automation that observed released
// just before controller acquisition cannot overlap a controller mutation.
type automationDispatchGuard struct {
	gate        *automationGate
	observation automationLockObservation
	target      hostlock.Target
	database    *enrolledDatabase
}

func beginAutomationDispatch(ctx context.Context, d *enrolledDatabase) (*automationDispatchGuard, error) {
	if d == nil || d.recheck(ctx) != nil || currentBootAuthorized(d.root, d.activation, d.proof) != nil || !noMaintenanceFence(d.root, d.proof.SHA256()) {
		return nil, hostlock.ErrUnavailable
	}
	gate, err := acquireAutomationGate(ctx)
	if err != nil {
		return nil, err
	}
	metadata, api := metadataClient(), escrowAPIClient()
	defer metadata.CloseIdleConnections()
	defer api.CloseIdleConnections()
	c := d.proof.Configuration()
	guard, err := bindAutomationDispatch(ctx, gate, c.Control, c.Resources, metadata, api)
	if err != nil || d.recheck(ctx) != nil || currentBootAuthorized(d.root, d.activation, d.proof) != nil || !noMaintenanceFence(d.root, d.proof.SHA256()) {
		_ = gate.close()
		return nil, hostlock.ErrUnavailable
	}
	_, scheduleErr := observeCompletedGraceScheduling(d.root, time.Now().UTC())
	if scheduleErr != nil || !graceDispatchesQuiescent(d.root) {
		_ = gate.close()
		return nil, hostlock.ErrUnavailable
	}
	guard.database = d
	if guard.check(ctx) != nil {
		_ = gate.close()
		return nil, hostlock.ErrUnavailable
	}
	return guard, nil
}

// bindAutomationDispatch consumes gate, including on failure. It cannot create
// authority from an imported observation; every binding performs the real
// original-bucket and current-lock observation while the gate remains owned.
func bindAutomationDispatch(ctx context.Context, gate *automationGate, target hostlock.Target, resources BootResourceIdentity, metadata, api *http.Client) (*automationDispatchGuard, error) {
	if gate.check(ctx) != nil {
		_ = gate.close()
		return nil, hostlock.ErrUnavailable
	}
	observation, err := observeAutomationLock(ctx, target, resources, metadata, api)
	guard := &automationDispatchGuard{gate: gate, observation: observation, target: target}
	if err != nil || guard.check(ctx) != nil {
		_ = gate.close()
		return nil, hostlock.ErrUnavailable
	}
	return guard, nil
}

func (g *automationDispatchGuard) check(ctx context.Context) error {
	if g == nil || g.gate.check(ctx) != nil || !g.observation.fresh(g.target, time.Now().UTC()) {
		return hostlock.ErrUnavailable
	}
	if g.database != nil && (g.database.recheck(ctx) != nil || currentBootAuthorized(g.database.root, g.database.activation, g.database.proof) != nil || !noMaintenanceFence(g.database.root, g.database.proof.SHA256())) {
		return hostlock.ErrUnavailable
	}
	return nil
}

// Admission and immediate pre-insert revalidation both consume the same live
// gate. Outcome recording remains available after cancellation or expiry so an
// uncertain command is never erased by a lost observation.
type guardedBackupAuthority struct {
	guard *automationDispatchGuard
	inner hostmongo.BackupDispatchAuthority
}

func (a guardedBackupAuthority) BeforeBackupCommand(ctx context.Context, i hostmongo.BackupCommandIntent) error {
	if a.inner == nil || a.guard.check(ctx) != nil {
		return hostlock.ErrUnavailable
	}
	if err := a.inner.BeforeBackupCommand(ctx, i); err != nil {
		return err
	}
	return a.guard.check(ctx)
}

func (a guardedBackupAuthority) RevalidateBackupCommand(ctx context.Context, i hostmongo.BackupCommandIntent) error {
	if a.inner == nil || a.guard.check(ctx) != nil {
		return hostlock.ErrUnavailable
	}
	if err := a.inner.RevalidateBackupCommand(ctx, i); err != nil {
		return err
	}
	return a.guard.check(ctx)
}

func (a guardedBackupAuthority) RecordBackupCommand(ctx context.Context, r hostmongo.BackupDispatchReceipt) error {
	if a.inner == nil {
		return hostlock.ErrUnavailable
	}
	return a.inner.RecordBackupCommand(ctx, r)
}

func writeEnrolledCanary(ctx context.Context, d *enrolledDatabase) (receipt hostmongo.CanaryReceipt, err error) {
	guard, err := beginAutomationDispatch(ctx, d)
	if err != nil {
		return receipt, err
	}
	defer func() {
		if guard.gate.close() != nil {
			receipt, err = hostmongo.CanaryReceipt{}, hostlock.ErrUnavailable
		}
	}()
	if d.recheck(ctx) != nil || !noMaintenanceFence(d.root, d.proof.SHA256()) || guard.check(ctx) != nil {
		return receipt, hostlock.ErrUnavailable
	}
	return hostmongo.WriteCanary(ctx, d.id, d.ca, d.password, time.Now().UTC().Truncate(time.Second))
}
