// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

// liveCalls counts the provider calls a live-timings test makes, by API, so a
// slow flow shows where its time goes (logged when the test ends).
var liveCalls struct {
	sync.Mutex
	counts map[string]int
	// recent keeps every call with its start time, logged as a timeline when
	// a live-timings test ends, to show where its time went.
	recent []liveCall
	// fixture is the wall time fixture programs spent answering emulated
	// requests: test overhead that a live provider call does not have.
	fixture time.Duration
	// fixtureRuns counts those programs; each is also counted as a request.
	fixtureRuns int
}

// liveFixtureTime adds one fixture program's wall time.
func liveFixtureTime(d time.Duration) {
	liveCalls.Lock()
	defer liveCalls.Unlock()
	if liveCalls.counts != nil {
		liveCalls.fixture += d
		liveCalls.fixtureRuns++
	}
}

type liveCall struct {
	at  time.Time
	key string
}

var liveCallID = regexp.MustCompile(`/[0-9][0-9a-zA-Z_.:-]*|/op-[0-9a-f]+|/ctrldb-[^/]+|/example-[^/]+`)

func liveCountCall(key string) {
	liveCalls.Lock()
	defer liveCalls.Unlock()
	if liveCalls.counts != nil {
		liveCalls.counts[key]++
		liveCalls.recent = append(liveCalls.recent, liveCall{time.Now(), key})
	}
}

// liveCountRequest counts one fake-provider request by host, method and path
// with identifiers collapsed.
func liveCountRequest(r *http.Request) {
	if liveEmulationLatencyNanos.Load() <= 0 {
		return
	}
	path := liveCallID.ReplaceAllString(r.URL.Path, "/{id}")
	liveCountCall(r.Method + " " + r.URL.Host + path)
}

// Live timings reproduce the provider speeds measured in live attempts 98-100
// (4 Dec 2026 audit): about 1.5 s per provider call, a VM stop of tens of
// seconds and a shorter start. Composite fakes otherwise answer instantly, so
// a time window that cannot hold a real operation passes every ordinary test.
var (
	liveEmulationLatencyNanos atomic.Int64
	liveStopNanos             atomic.Int64
	liveStartNanos            atomic.Int64
	liveResizeNanos           atomic.Int64
	// liveOperationUntil (Unix ns) is when the last emulated VM power change
	// or disk resize finishes. The provider answers the request at once, as
	// the live API does; reads of compute instances, disks and operations
	// wait until then, as polling a running operation would.
	liveOperationUntil atomic.Int64
	// livePowerUntil (Unix ns) is when the last emulated VM stop or start
	// finishes; until then its operation reads report RUNNING, as the live
	// API does, instead of being held open.
	livePowerUntil atomic.Int64
)

// livePowerPending reports whether an emulated VM power operation runs.
func livePowerPending() bool {
	return time.Now().Before(time.Unix(0, livePowerUntil.Load()))
}

// liveOperationStarted records an emulated operation of duration d.
func liveOperationStarted(d time.Duration) {
	if d > 0 {
		liveOperationUntil.Store(time.Now().Add(d).UnixNano())
	}
}

// liveOperationWait holds a compute read until the last emulated operation
// finishes; it reports whether the wait completed before ctx ended.
func liveOperationWait(ctx context.Context) bool {
	return liveTimingsDelay(ctx, time.Until(time.Unix(0, liveOperationUntil.Load())))
}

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
// liveHostCommandSeconds is how long a real host takes to answer each restart
// preparation command. Measured from the host receipts of live attempt 176
// (22 Dec 2026), where one owner read on the host took about 9 s. The stops
// are modelled from the full host inspections they make at 3 s each (live
// attempts 176 to 179): stop-services inspects the engine (2 s), then makes two
// inspections and the paused-PITR reads before each signal (7 s each) and one
// at the end, with up to 5 s for PBM and 30 s for MongoDB to exit, and an
// allowance for a slow host; stop-engine makes three inspections and stops two
// units. The emulated host acknowledges at the end of this
// time. Fake hosts otherwise answer at once, which hid live attempts 171 and
// 176 (the host ran out of the one-minute provider check before signalling).
var liveHostCommandSeconds = map[string]float64{
	"begin": 10, "refresh": 9, "pause-pitr": 47, "drain-pitr": 12, "bridge-pitr": 12, "pitr-bytes": 6,
	"route-bytes": 18, "provider-boundary": 2, "stop-services": 60, "stop-engine": 25,
	// Measured in live attempt 183 (28 Dec 2026).
	"resume-begin": 7, "resume-engine": 9, "resume-services": 17, "resume-health": 12, "resume-pitr": 13,
	"resume-recovered-health": 15, "resume-completion-health": 16,
	// Not yet measured to completion: allowances from the checks each makes
	// (attempt 183 spent 5 s in resume-complete-boot before it was refused).
	"resume-complete-boot": 8, "resume-complete": 4, "resume-finish": 4,
}

// liveCompletionHealthAge is how old the database reading in the final health
// already is when the host answers (live attempt 183). The reading lasts 30 s
// and must cover the boot, completion and finish commands that follow.
func liveCompletionHealthAge() time.Duration {
	if liveEmulationLatencyNanos.Load() <= 0 {
		return 0
	}
	return 8500 * time.Millisecond
}

// livePITRSpanNanos is how long the emulated PBM takes to close the first
// chunk after PITR resumes; zero closes it before the second probe.
var livePITRSpanNanos atomic.Int64

// liveHostCommandDelay waits as long as a real host takes to answer kind,
// only under live timings.
func liveHostCommandDelay(kind string) {
	if liveEmulationLatencyNanos.Load() <= 0 {
		return
	}
	time.Sleep(time.Duration(liveHostCommandSeconds[kind] * float64(time.Second)))
}

func withLiveTimings(t *testing.T) {
	t.Helper()
	if !selectedAlone(t) {
		t.Skip("live timings: run alone (cloud-test/plans/live-timings-*.json)")
	}
	setProviderLatency(t, liveCallLatency)
	// Production reuses a verified identity for 30 seconds (owner decision A,
	// 3 Dec 2026); without it every check repeats the identity reads.
	withIdentityReuse(t)
	liveCalls.Lock()
	liveCalls.counts, liveCalls.recent = map[string]int{}, nil
	liveCalls.Unlock()
	began := time.Now()
	savedTrace := processTrace
	processTrace = func(arguments []string, mutation string) {
		if savedTrace != nil {
			savedTrace(arguments, mutation)
		}
		words := arguments
		if len(words) > 4 {
			words = words[:4]
		}
		liveCountCall("process " + strings.Join(words, " "))
	}
	t.Cleanup(func() {
		processTrace = savedTrace
		liveCalls.Lock()
		counts, recent := liveCalls.counts, liveCalls.recent
		fixture, fixtureRuns := liveCalls.fixture, liveCalls.fixtureRuns
		liveCalls.counts, liveCalls.recent, liveCalls.fixture, liveCalls.fixtureRuns = nil, nil, 0, 0
		liveCalls.Unlock()
		// The whole timeline, consecutive repeats of one call collapsed.
		var timeline []string
		for i := 0; i < len(recent); {
			key := recent[i].key
			if strings.HasPrefix(key, "process ") {
				// A fixture program's argv carries its whole script.
				key = "process (fixture program)"
			}
			j := i + 1
			for j < len(recent) && (recent[j].key == recent[i].key || strings.HasPrefix(key, "process ") && strings.HasPrefix(recent[j].key, "process ")) {
				j++
			}
			if len(key) > 120 {
				key = key[:120]
			}
			timeline = append(timeline, fmt.Sprintf("%8.1fs x%-3d %s", recent[i].at.Sub(began).Seconds(), j-i, strings.ReplaceAll(key, "\n", " ")))
			i = j
		}
		t.Logf("live-timings timeline, %d calls (seconds since start):\n%s", len(recent), strings.Join(timeline, "\n"))
		keys := make([]string, 0, len(counts))
		total := 0
		for key, n := range counts {
			keys = append(keys, key)
			total += n
		}
		sort.Slice(keys, func(i, j int) bool { return counts[keys[i]] > counts[keys[j]] })
		var lines []string
		for _, key := range keys {
			lines = append(lines, fmt.Sprintf("%5d %s", counts[key], key))
		}
		t.Logf("live-timings provider calls: %d\n%s", total, strings.Join(lines, "\n"))
		// Fixture programs are emulation overhead: their wall time is not part
		// of a live run, and each is counted above as both request and process.
		t.Logf("live-timings fixture programs: %d runs, %s wall time (test overhead, not provider time)", fixtureRuns, fixture.Round(time.Second))
	})
	for value, d := range map[*atomic.Int64]time.Duration{&liveEmulationLatencyNanos: liveCallLatency, &liveStopNanos: liveStopTime, &liveStartNanos: liveStartTime, &liveResizeNanos: liveResizeTime} {
		saved := value.Swap(int64(d))
		t.Cleanup(func() { value.Store(saved) })
	}
}

// A complete original-VM restart (preparation, host fence, stop, start,
// recovery, verified release) at live provider speeds.
func TestOriginalVMRestartLifecycleWithLiveTimingsThroughSDK(t *testing.T) {
	withLiveTimings(t)
	// The production path: vm-restart issues its own preparation and recovery
	// credentials instead of using fixture access made before the preview.
	runMaintenancePreviewSDK(t, 1, true, "credentials-none-release")
}

// A restart that really waits for the first chunk of the longest supported PITR
// span, at the production probe pace. Provider and host calls answer at once:
// with live timings as well, the test would exceed the runner's one-hour limit,
// so the live-timings test instead requires room for this wait. No ordinary
// test waited, which hid that 64 probes five seconds apart ended long before
// a 15-minute chunk (24 Dec 2026).
func TestOriginalVMRestartWaitsForLongestPITRSpanThroughSDK(t *testing.T) {
	if !selectedAlone(t) {
		t.Skip("real 20-minute wait: run alone (cloud-test/plans/live-wait-vm-restart.json)")
	}
	livePITRSpanNanos.Store(int64(vmmaintenance.MaxRestartPITRSpanMinutes*time.Minute + 20*time.Second))
	t.Cleanup(func() { livePITRSpanNanos.Store(0) })
	runMaintenancePreviewSDK(t, 1, true, "credentials-none-release")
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
