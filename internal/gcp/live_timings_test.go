// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// Live timings reproduce the provider speeds measured in live attempts 98-100
// (4 Dec 2026 audit): about 1.5 s per provider call, a VM stop of tens of
// seconds and a shorter start. Composite fakes otherwise answer instantly, so
// a time window that cannot hold a real operation passes every ordinary test.
var (
	liveEmulationLatencyNanos atomic.Int64
	liveStopNanos             atomic.Int64
	liveStartNanos            atomic.Int64
	liveResizeNanos           atomic.Int64
)

const (
	liveCallLatency = 1500 * time.Millisecond
	liveStopTime    = 45 * time.Second
	liveStartTime   = 20 * time.Second
	liveResizeTime  = 20 * time.Second
)

// liveTimingsDelay waits d unless ctx ends first; it reports whether the full
// delay elapsed. A zero delay returns at once.
func liveTimingsDelay(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return true
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// withLiveTimings runs one test at live provider speeds. Such a test takes
// minutes of real time, so it runs only when selected alone (a cloud plan
// whose testRegex names exactly this test).
func withLiveTimings(t *testing.T) {
	t.Helper()
	if !selectedAlone(t) {
		t.Skip("live timings: run alone (cloud-test/plans/live-timings-*.json)")
	}
	setProviderLatency(t, liveCallLatency)
	for value, d := range map[*atomic.Int64]time.Duration{&liveEmulationLatencyNanos: liveCallLatency, &liveStopNanos: liveStopTime, &liveStartNanos: liveStartTime, &liveResizeNanos: liveResizeTime} {
		saved := value.Swap(int64(d))
		t.Cleanup(func() { value.Store(saved) })
	}
}

// A complete original-VM restart (preparation, host fence, stop, start,
// recovery, verified release) at live provider speeds.
func TestOriginalVMRestartLifecycleWithLiveTimingsThroughSDK(t *testing.T) {
	withLiveTimings(t)
	runMaintenancePreviewSDK(t, 1, true, "none-release")
}

// Review preparation (lock, administrator certificate, authenticated host
// inspection, durable review, verified release) at live provider speeds.
func TestHostInspectionPreparationWithLiveTimingsThroughSDK(t *testing.T) {
	withLiveTimings(t)
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Add(-24*time.Hour).Truncate(time.Second).Format(time.RFC3339Nano))
	b, original, now := originalMaintenanceFixture(t)
	runHostInspectionPreparationSDK(t, b, original, now, 0, "none")
}

// A complete first disk growth (admission, cloud resize, filesystem growth,
// verification, verified release) at live provider speeds.
func TestDeploymentDiskGrowthWithLiveTimingsThroughSDK(t *testing.T) {
	withLiveTimings(t)
	runGrowthCompleteSDK(t, "none")
}
