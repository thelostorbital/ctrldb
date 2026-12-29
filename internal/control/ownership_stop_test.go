// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestOwnershipStopConvergesAfterCanceledAttempt(t *testing.T) {
	manager := &OwnershipManager{requests: make(chan ownershipRequest), done: make(chan struct{})}
	ticker := &controllableTicker{ticks: make(chan time.Time), stopped: make(chan struct{})}
	go manager.run(context.Background(), &ownershipRuntime{ticker: ticker, mode: ownershipPrelock})
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := manager.Stop(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled stop: %v", err)
	}
	select {
	case <-manager.done:
		t.Fatal("canceled attempt unexpectedly stopped manager")
	default:
	}
	ctx, finish := context.WithTimeout(context.Background(), 5*time.Second)
	defer finish()
	results := make(chan error, 8)
	for range 8 {
		go func() { results <- manager.Stop(ctx) }()
	}
	for range 8 {
		if err := <-results; err != nil {
			t.Fatalf("concurrent stop: %v", err)
		}
	}
	select {
	case <-manager.done:
	default:
		t.Fatal("stop returned before actor ended")
	}
	select {
	case <-ticker.stopped:
	default:
		t.Fatal("ticker remains active")
	}
	if err := manager.Stop(context.Background()); err != nil {
		t.Fatalf("repeated stop: %v", err)
	}
}

func TestOwnershipRequestPreservesPublishedTerminalResponse(t *testing.T) {
	// Publish the response and close done before the requester can choose its
	// next select. This reproduces the real actor terminal handoff race.
	for range 100 {
		manager := &OwnershipManager{requests: make(chan ownershipRequest), done: make(chan struct{})}
		go func() {
			request := <-manager.requests
			request.response <- ownershipResponse{mode: ownershipReleased}
			close(request.response)
			close(manager.done)
		}()
		response, err := manager.request(context.Background(), operationRelease, BootstrapLockHandleV2{})
		if err != nil || response.mode != ownershipReleased {
			t.Fatalf("published release lost: %v", err)
		}
	}
}
