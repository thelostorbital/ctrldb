// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostlock"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

func automationGateTestAddress(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "ctrldb-gate-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	if runtime.GOOS == "linux" {
		return "@" + filepath.Base(dir)
	}
	return filepath.Join(dir, "gate.sock")
}

func TestAutomationGateExcludesCompetingActorsUntilClose(t *testing.T) {
	ctx := context.Background()
	address := automationGateTestAddress(t)
	first, err := listenAutomationGate(ctx, address)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.close() }()
	for range 2 {
		result := make(chan error, 1)
		go func() {
			g, err := listenAutomationGate(ctx, address)
			if g != nil {
				_ = g.close()
			}
			result <- err
		}()
		if err := <-result; !errors.Is(err, hostlock.ErrUnavailable) {
			t.Fatal("concurrent actor entered", err)
		}
	}
	if first.check(ctx) != nil || first.close() != nil || first.check(ctx) == nil {
		t.Fatal("gate lifetime")
	}
	next, err := listenAutomationGate(ctx, address)
	if err != nil {
		t.Fatal("gate was not released", err)
	}
	defer func() { _ = next.close() }()
	// Closing an old handle again must never unlink or close the new actor's gate.
	if first.close() != nil {
		t.Fatal("idempotent close")
	}
	competing, err := listenAutomationGate(ctx, address)
	if competing != nil {
		_ = competing.close()
	}
	if err == nil || next.check(ctx) != nil {
		t.Fatal("old close released another actor")
	}
}

// Live attempt 154: the backup and health timers started in the same second and
// the backup was refused while the health canary briefly held the gate.
func TestAutomationGateWaitsBoundedForAHeldGate(t *testing.T) {
	ctx := context.Background()
	t.Run("released during the wait", func(t *testing.T) {
		address := automationGateTestAddress(t)
		holder, err := listenAutomationGate(ctx, address)
		if err != nil {
			t.Fatal(err)
		}
		released := make(chan struct{})
		go func() {
			time.Sleep(300 * time.Millisecond)
			if holder.close() != nil {
				t.Error("holder close")
			}
			close(released)
		}()
		gate, err := waitAutomationGate(ctx, address, 10*time.Second, 20*time.Millisecond)
		<-released
		if err != nil || gate == nil || gate.check(ctx) != nil {
			t.Fatal("waiter did not acquire the released gate", err)
		}
		if gate.close() != nil {
			t.Fatal("waiter close")
		}
	})
	t.Run("held for the whole wait", func(t *testing.T) {
		address := automationGateTestAddress(t)
		holder, err := listenAutomationGate(ctx, address)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = holder.close() }()
		start := time.Now()
		gate, err := waitAutomationGate(ctx, address, 200*time.Millisecond, 20*time.Millisecond)
		if gate != nil || !errors.Is(err, hostlock.ErrUnavailable) || time.Since(start) < 200*time.Millisecond {
			t.Fatal("waiter entered a held gate or stopped early", err)
		}
		if holder.check(ctx) != nil {
			t.Fatal("waiter disturbed the holder")
		}
	})
	t.Run("canceled while waiting", func(t *testing.T) {
		address := automationGateTestAddress(t)
		holder, err := listenAutomationGate(ctx, address)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = holder.close() }()
		waitCtx, cancel := context.WithCancel(ctx)
		time.AfterFunc(100*time.Millisecond, cancel)
		start := time.Now()
		gate, err := waitAutomationGate(waitCtx, address, 10*time.Second, 20*time.Millisecond)
		if gate != nil || !errors.Is(err, hostlock.ErrUnavailable) || time.Since(start) > 5*time.Second {
			t.Fatal("cancellation did not end the wait", err)
		}
	})
	t.Run("invalid arguments", func(t *testing.T) {
		address := automationGateTestAddress(t)
		for _, c := range []struct{ wait, poll time.Duration }{{0, time.Millisecond}, {time.Second, 0}} {
			if gate, err := waitAutomationGate(ctx, address, c.wait, c.poll); gate != nil || err == nil {
				t.Fatal("invalid wait accepted")
			}
		}
	})
}

func TestAutomationGateCancellationAndPlatformRefusal(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if gate, err := listenAutomationGate(ctx, automationGateTestAddress(t)); err == nil || gate != nil {
		t.Fatal("canceled acquisition")
	}
	//nolint:staticcheck // Deliberately exercise an invalid nil caller context.
	if gate, err := listenAutomationGate(nil, automationGateTestAddress(t)); err == nil || gate != nil {
		t.Fatal("nil context")
	}
	if runtime.GOOS != "linux" {
		if gate, err := acquireAutomationGate(context.Background()); err == nil || gate != nil {
			t.Fatal("unsupported platform")
		}
	}
	if (*automationGate)(nil).check(context.Background()) == nil {
		t.Fatal("nil gate")
	}
}

func TestAutomationDispatchReadsReleasedStateOnlyWhileGateHeld(t *testing.T) {
	for _, fault := range []string{"", "held", "missing lock", "denied", "bucket replacement", "generation changes", "canceled during"} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			target, resources, metadata, api, _ := automationLockFixture(t, fault, cancel)
			address := automationGateTestAddress(t)
			gate, err := listenAutomationGate(ctx, address)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = gate.close() }()
			transport := api.Transport
			api.Transport = escrowTransport(func(r *http.Request) (*http.Response, error) {
				competing, err := listenAutomationGate(context.Background(), address)
				if competing != nil {
					_ = competing.close()
				}
				if err == nil {
					t.Fatal("cloud observation ran without exclusion")
				}
				return transport.RoundTrip(r)
			})
			guard, err := bindAutomationDispatch(ctx, gate, target, resources, metadata, api)
			if fault == "" {
				if err != nil || guard == nil || guard.check(ctx) != nil {
					t.Fatal("released dispatch refused", err)
				}
				if gate.close() != nil || guard.check(ctx) == nil {
					t.Fatal("closed gate retained authority")
				}
			} else if err == nil || guard != nil || gate.check(context.Background()) == nil {
				t.Fatal("unsafe dispatch guard", err)
			}
			next, err := listenAutomationGate(context.Background(), address)
			if err != nil {
				t.Fatal("failure leaked the gate", err)
			}
			_ = next.close()
		})
	}
}

type automationAuthorityFixture struct {
	before, revalidate, records int
	during                      func()
}

func (a *automationAuthorityFixture) BeforeBackupCommand(context.Context, hostmongo.BackupCommandIntent) error {
	a.before++
	if a.during != nil {
		a.during()
	}
	return nil
}
func (a *automationAuthorityFixture) RevalidateBackupCommand(context.Context, hostmongo.BackupCommandIntent) error {
	a.revalidate++
	if a.during != nil {
		a.during()
	}
	return nil
}
func (a *automationAuthorityFixture) RecordBackupCommand(context.Context, hostmongo.BackupDispatchReceipt) error {
	a.records++
	return nil
}

func TestGuardedBackupAuthorityRefusesLostGateAndPreservesLateReceipt(t *testing.T) {
	for _, fault := range []string{"", "closed", "expired", "canceled", "closed during", "expired during"} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			target, resources, metadata, api, _ := automationLockFixture(t, "", nil)
			gate, err := listenAutomationGate(ctx, automationGateTestAddress(t))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = gate.close() }()
			guard, err := bindAutomationDispatch(ctx, gate, target, resources, metadata, api)
			if err != nil {
				t.Fatal(err)
			}
			inner := &automationAuthorityFixture{}
			authority := guardedBackupAuthority{guard, inner}
			switch fault {
			case "closed":
				_ = gate.close()
			case "expired":
				guard.observation.validUntil = time.Now().UTC()
			case "canceled":
				cancel()
			case "closed during":
				inner.during = func() { _ = gate.close() }
			case "expired during":
				inner.during = func() { guard.observation.validUntil = time.Now().UTC() }
			}
			beforeErr := authority.BeforeBackupCommand(ctx, hostmongo.BackupCommandIntent{})
			revalidateErr := authority.RevalidateBackupCommand(ctx, hostmongo.BackupCommandIntent{})
			if (beforeErr == nil) != (fault == "") || (revalidateErr == nil) != (fault == "") {
				t.Fatal("invalid admission", beforeErr, revalidateErr)
			}
			if (fault == "closed" || fault == "expired" || fault == "canceled") && (inner.before != 0 || inner.revalidate != 0) {
				t.Fatal("inner authority called after refusal")
			}
			if authority.RecordBackupCommand(ctx, hostmongo.BackupDispatchReceipt{Dispatched: true}) != nil || inner.records != 1 {
				t.Fatal("late dispatch evidence lost")
			}
		})
	}
}

func TestNativeAutomationGateUsesSharedLinuxAddress(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux abstract socket semantics require Linux")
	}
	first, err := acquireAutomationGate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.close() }()
	if first.listener.Addr().String() != automationGateAddress {
		t.Fatal("unexpected gate namespace")
	}
	// A second actor waits while the gate is held and is refused at its deadline.
	waitCtx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	second, err := acquireAutomationGate(waitCtx)
	if second != nil {
		_ = second.close()
	}
	if err == nil {
		t.Fatal("production gate admitted a second actor")
	}
}
