// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"errors"
	"sort"
	"sync"
	"testing"
	"time"
)

func TestTroubleshooterPacerCoordinatesConcurrentRequests(t *testing.T) {
	p := troubleshooterPacer{window: 15 * time.Millisecond, limit: 2}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	var mu sync.Mutex
	var grants []time.Time
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := p.wait(ctx, "example-project"); err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			grants = append(grants, time.Now())
			mu.Unlock()
		}()
	}
	wg.Wait()
	sort.Slice(grants, func(i, j int) bool { return grants[i].Before(grants[j]) })
	if len(grants) != 8 {
		t.Fatal("missing permits", len(grants))
	}
	for i := 0; i+2 < len(grants); i++ {
		if grants[i+2].Sub(grants[i]) < p.window-time.Millisecond {
			t.Fatal("rolling window exceeded", grants)
		}
	}
	if grants[7].Sub(grants[0]) < 3*p.window-time.Millisecond {
		t.Fatal("requests escaped pacing", grants)
	}
}

func TestTroubleshooterPacerCancellationDoesNotReserveCapacity(t *testing.T) {
	p := troubleshooterPacer{window: time.Hour, limit: 1}
	if err := p.wait(context.Background(), "example-project"); err != nil {
		t.Fatal(err)
	}
	before := p.projects["example-project"].issued[0]
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := p.wait(ctx, "example-project"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if !p.projects["example-project"].issued[0].Equal(before) {
		t.Fatal("cancellation reserved a permit")
	}
	if err := p.wait(context.Background(), "another-example-project"); err != nil {
		t.Fatal(err)
	}
	canceled, stop := context.WithCancel(context.Background())
	stop()
	if err := p.wait(canceled, "unused-example-project"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, ok := p.projects["unused-example-project"]; ok {
		t.Fatal("canceled request consumed quota")
	}
}
