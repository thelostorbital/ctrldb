// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestBackupAccessProbesBoundConcurrencyAndJoin(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	entered := make(chan int, 16)
	release := make(chan struct{})
	done := make(chan error, 1)
	var active atomic.Int32
	var peak atomic.Int32
	counts := make([]atomic.Int32, 16)
	go func() {
		done <- runBackupAccessProbes(ctx, len(counts), func(ctx context.Context, i int) error {
			n := active.Add(1)
			defer active.Add(-1)
			for old := peak.Load(); n > old; old = peak.Load() {
				if peak.CompareAndSwap(old, n) {
					break
				}
			}
			counts[i].Add(1)
			entered <- i
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}()
	for i := 0; i < 2; i++ {
		select {
		case <-entered:
		case <-ctx.Done():
			t.Fatal("two independent reads did not start")
		}
	}
	if active.Load() != 2 {
		t.Fatal("unexpected concurrency", active.Load())
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if active.Load() != 0 || peak.Load() > 2 {
		t.Fatal("workers escaped concurrency bound or join")
	}
	for i := range counts {
		if counts[i].Load() != 1 {
			t.Fatal("missing or duplicate tuple", i)
		}
	}
}

func TestBackupAccessProbesCancelAndRejectPartialCollection(t *testing.T) {
	for _, failure := range []string{"read", "cancel"} {
		t.Run(failure, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			entered := make(chan struct{}, 4)
			release := make(chan struct{})
			done := make(chan error, 1)
			var active, calls atomic.Int32
			sentinel := errors.New("provider read failed")
			go func() {
				done <- runBackupAccessProbes(ctx, 56, func(ctx context.Context, i int) error {
					calls.Add(1)
					active.Add(1)
					defer active.Add(-1)
					entered <- struct{}{}
					if i == 0 && failure == "read" {
						select {
						case <-release:
							return sentinel
						case <-ctx.Done():
							return ctx.Err()
						}
					}
					<-ctx.Done()
					return ctx.Err()
				})
			}()
			for i := 0; i < 2; i++ {
				select {
				case <-entered:
				case <-ctx.Done():
					t.Fatal("workers did not start")
				}
			}
			if failure == "read" {
				close(release)
			} else {
				cancel()
			}
			err := <-done
			if err == nil || active.Load() != 0 || calls.Load() != 2 {
				t.Fatal("partial collection accepted or workers not joined", err, active.Load(), calls.Load())
			}
			if failure == "read" && !errors.Is(err, sentinel) {
				t.Fatal("first failure lost", err)
			}
		})
	}
	expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if runBackupAccessProbes(expired, 56, func(context.Context, int) error { t.Fatal("expired collection dispatched"); return nil }) == nil {
		t.Fatal("expired collection accepted")
	}
}

func TestBackupAccessProbesDeadlineJoinsWorkers(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	var active atomic.Int32
	err := runBackupAccessProbes(ctx, 56, func(ctx context.Context, _ int) error {
		active.Add(1)
		defer active.Add(-1)
		<-ctx.Done()
		return ctx.Err()
	})
	if !errors.Is(err, context.DeadlineExceeded) || active.Load() != 0 {
		t.Fatal("deadline did not stop and join collection", err, active.Load())
	}
}
