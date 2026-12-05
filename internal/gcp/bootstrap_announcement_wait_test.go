// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Composite tests serve the serial announcement before installation starts, and
// their fault cases expect the first failed observation to stop the stage. A
// zero wait keeps that single observation; the waiting itself is covered by
// TestAwaitAnnouncementPollsBoundedAndStopsWithoutAuthority below.
func init() { bootstrapAnnouncementWait = 0 }

func TestAwaitAnnouncementPollsBoundedAndStopsWithoutAuthority(t *testing.T) {
	missing := errors.New("announcement not yet on the serial console")
	for name, c := range map[string]struct {
		failures, wantCalls int
		wait                time.Duration
		current             bool
		ok                  bool
	}{
		"appears after two misses": {failures: 2, wantCalls: 3, wait: time.Second, current: true, ok: true},
		"zero wait is one read":    {failures: 5, wantCalls: 1, wait: 0, current: true},
		"authority lapsed":         {failures: 5, wantCalls: 1, wait: time.Second, current: false},
		"wait ends":                {failures: 1000, wantCalls: 0, wait: 50 * time.Millisecond, current: true},
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			observe := func(context.Context, BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error) {
				calls++
				if calls > c.failures {
					return BootstrapHostKeyObservation{}, nil
				}
				return BootstrapHostKeyObservation{}, missing
			}
			start := time.Now()
			_, err := awaitAnnouncement(context.Background(), BootstrapHostKeyTarget{}, observe, func(context.Context) bool { return c.current }, c.wait, 5*time.Millisecond)
			if (err == nil) != c.ok || (c.wantCalls > 0 && calls != c.wantCalls) || time.Since(start) > 2*time.Second {
				t.Fatal("unexpected wait outcome", err, calls)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := awaitAnnouncement(ctx, BootstrapHostKeyTarget{}, func(context.Context, BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error) {
		return BootstrapHostKeyObservation{}, missing
	}, func(context.Context) bool { return true }, time.Minute, time.Millisecond); err == nil {
		t.Fatal("canceled wait continued")
	}
}
