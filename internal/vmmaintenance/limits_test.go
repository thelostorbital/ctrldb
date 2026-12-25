// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package vmmaintenance

import (
	"testing"
	"time"
)

func TestRestartLimitsHoldTheLongestSupportedPITRSpan(t *testing.T) {
	for minutes, want := range map[int64]bool{-1: false, 0: false, 1: true, 15: true, 20: true, 21: false, 1 << 62: false} {
		if SupportsRestartPITRSpan(minutes) != want {
			t.Fatal("wrong span decision", minutes)
		}
	}
	span := MaxRestartPITRSpanMinutes * time.Minute
	// The waits alone, without the time each probe takes, outlast the span.
	if wait := (MaxRecoveryProbes - 1) * RecoveryProbeInterval; wait < span+30*time.Second {
		t.Fatal("recovery probes end before the first chunk of the longest span", wait)
	}
	// About 38 minutes at measured provider speed, plus the wait, plus margin.
	if 38*time.Minute+span+10*time.Minute > MaxRestartDuration || MaxRestartDuration+10*time.Minute > ReviewValidity {
		t.Fatal("restart limits cannot hold the longest supported span")
	}
}
