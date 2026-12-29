// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// This fixture replaces provider reads only; the production collector,
// scheduling, snapshot publication, and failure handling run unchanged.
type sessionRefreshEnvironment struct {
	hostStageEnvironment
	refresh func(context.Context, *deploymentHostInstaller) (time.Time, error)
}

func (e sessionRefreshEnvironment) stageRevalidate(ctx context.Context, a *deploymentHostInstaller) (time.Time, error) {
	return e.refresh(ctx, a)
}

func refreshSessionFixture(until time.Time, refresh func(context.Context, *deploymentHostInstaller) (time.Time, error)) *deploymentHostSession {
	p := &approvedPrivateNetwork{
		owner:  &approvedDeploymentOwnership{store: &deploymentLockStore{read: &ReadClient{clock: time.Now, evidenceTTL: 3 * time.Second}}},
		escrow: &deploymentEscrowStage{},
	}
	return &deploymentHostSession{
		access: &deploymentHostInstaller{p: p, env: sessionRefreshEnvironment{refresh: refresh}, journal: &deploymentWriteJournalFiles{records: map[string]deploymentLockJournalFile{}}},
		until:  until, wake: make(chan struct{}, 1),
		issued: map[string][]byte{}, verified: map[string][]byte{},
	}
}

func TestHostSessionAdmissionRefreshContinuesDuringProtectionRead(t *testing.T) {
	until := time.Now().UTC().Add(2 * time.Second)
	refreshed := make(chan time.Time, 1)
	s := refreshSessionFixture(until, func(ctx context.Context, a *deploymentHostInstaller) (time.Time, error) {
		deadline, _ := ctx.Deadline()
		a.revalidations++
		a.journal.records[fmt.Sprintf("host-session-%d", a.revalidations)] = deploymentLockJournalFile{data: []byte("fresh admission")}
		refreshed <- deadline
		return time.Now().UTC().Add(time.Minute), nil
	})
	s.request = &hostoperation.Request{}
	// Hold the protection read at its original-target lookup until renewal has
	// run. With a single serial collector this prevents the due refresh forever.
	s.access.p.mu.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); s.collect(ctx, ctx) }()
	defer func() {
		cancel()
		s.access.p.mu.Unlock()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("collector did not join both workers")
		}
	}()
	select {
	case deadline := <-refreshed:
		if !deadline.Equal(until) {
			t.Fatal("renewal did not retain the previous snapshot deadline")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("protection read starved admission renewal")
	}
}

func TestHostSessionAdmissionRefreshFailureClearsSnapshot(t *testing.T) {
	for _, fault := range []string{"read-failure", "expiry", "cancellation", "late-success"} {
		t.Run(fault, func(t *testing.T) {
			started := make(chan struct{})
			s := refreshSessionFixture(time.Now().UTC().Add(200*time.Millisecond), func(ctx context.Context, _ *deploymentHostInstaller) (time.Time, error) {
				close(started)
				if fault != "read-failure" {
					<-ctx.Done()
					if fault == "late-success" {
						return time.Now().UTC().Add(time.Minute), nil
					}
					return time.Time{}, ctx.Err()
				}
				return time.Time{}, errors.New("provider read failed")
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan struct{})
			go func() { defer close(done); s.collect(ctx, ctx) }()
			select {
			case <-started:
			case <-time.After(5 * time.Second):
				t.Fatal("renewal did not start")
			}
			if fault == "cancellation" {
				cancel()
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("failed renewal left a collector running")
			}
			if !s.failed || !s.until.IsZero() || s.budget != "" || len(s.issued) != 0 {
				t.Fatal("failed renewal retained admission or issued protection")
			}
			want := "renewal-deadline"
			switch fault {
			case "read-failure":
				want = "renewal-revalidation"
			case "cancellation":
				want = "renewal-canceled"
			}
			if s.admissionFailure != want {
				t.Fatalf("renewal diagnostic=%q want=%q", s.admissionFailure, want)
			}
		})
	}
}

// Once a verified snapshot covers the fixed session deadline, another refresh
// cannot extend its authority. It must not spin inside the renewal margin.
func TestHostSessionFinalAdmissionDoesNotSpin(t *testing.T) {
	until := time.Now().UTC().Add(150 * time.Millisecond)
	called := make(chan struct{}, 1)
	s := refreshSessionFixture(until, func(context.Context, *deploymentHostInstaller) (time.Time, error) {
		select {
		case called <- struct{}{}:
		default:
		}
		return time.Time{}, errors.New("unexpected refresh")
	})
	s.access.deadline = until
	ctx, cancel := context.WithDeadline(context.Background(), until)
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); s.maintainAdmission(ctx, ctx) }()
	select {
	case <-called:
		t.Fatal("fully covered final session window triggered a redundant refresh")
	case <-done:
		if time.Now().Before(until) || !s.until.Equal(until) || s.failed || s.admissionFailure != "" {
			t.Fatal("final snapshot was extended or invalidated before session expiry")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("final admission wait ignored session expiry")
	}
}

// A session that ends normally stops collection without interrupting a running
// admission refresh: a cancelled refresh would poison the provider and refuse
// the completed session. The refresh completes and its real outcome stands.
func TestHostSessionEndDoesNotInterruptRunningRefresh(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	s := refreshSessionFixture(time.Now().UTC().Add(2*time.Second), func(ctx context.Context, a *deploymentHostInstaller) (time.Time, error) {
		close(started)
		<-release
		if ctx.Err() != nil {
			return time.Time{}, ctx.Err()
		}
		a.revalidations++
		a.journal.records[fmt.Sprintf("host-session-%d", a.revalidations)] = deploymentLockJournalFile{data: []byte("fresh admission")}
		return time.Now().UTC().Add(time.Minute), nil
	})
	session, end := context.WithCancel(context.Background())
	defer end()
	refresh, abort := context.WithCancel(context.Background())
	defer abort()
	done := make(chan struct{})
	go func() { defer close(done); s.collect(session, refresh) }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("renewal did not start")
	}
	end()
	select {
	case <-done:
		t.Fatal("collector returned before the running refresh finished")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("collector did not join after the refresh finished")
	}
	if s.failed || s.admissionFailure != "" || s.until.IsZero() || s.budget == "" {
		t.Fatal("orderly session end invalidated a successful refresh", s.failed, s.admissionFailure)
	}
}
