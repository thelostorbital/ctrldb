// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestPhaseTimerTotalsNamedChecks(t *testing.T) {
	// Without a timer the call is a no-op.
	phaseSince(context.Background(), "claim-identity", time.Now())

	ctx, timer := withPhaseTimer(context.Background())
	phaseSince(ctx, "claim-identity", time.Now().Add(-1500*time.Millisecond))
	phaseSince(ctx, "engine-revalidate", time.Now().Add(-200*time.Millisecond))
	phaseSince(ctx, "claim-identity", time.Now().Add(-500*time.Millisecond))
	got := timer.String()
	identity, engine := timer.totals["claim-identity"], timer.totals["engine-revalidate"]
	if identity.count != 2 || identity.spent < 2*time.Second || engine.count != 1 || engine.spent < 200*time.Millisecond || !strings.HasPrefix(got, "claim-identity=2x") || !strings.Contains(got, " engine-revalidate=1x") {
		t.Fatal("summary", got)
	}
	if !phaseTimingPattern.MatchString(got) {
		t.Fatal("summary not loggable", got)
	}
	// Derived contexts share the timer.
	child, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	phaseSince(child, "observe-read", time.Now())
	if timer.totals["observe-read"].count != 1 {
		t.Fatal("derived context did not record")
	}
	// At most 24 names, so the host log line stays bounded.
	for i := range 40 {
		phaseSince(ctx, "extra-"+string(rune('a'+i%26))+string(rune('a'+i/26)), time.Now())
	}
	if len(timer.order) != 24 || !phaseTimingPattern.MatchString(timer.String()) {
		t.Fatal("phase count not bounded", len(timer.order))
	}
	var none *phaseTimer
	if none.String() != "" || phaseTimingPattern.MatchString("") || phaseTimingPattern.MatchString("a=1x2ms; rm") {
		t.Fatal("empty or foreign summary accepted")
	}
}
