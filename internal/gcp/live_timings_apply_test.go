// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostsession"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

// The complete approved-deployment apply (control storage through closure and
// verified lock release) at live provider speeds and the production evidence
// lifetime. Every live attempt 96-100 failed inside this flow on a time window
// that instantly answering fixtures never exercised.
func TestApplyApprovedDeploymentWithLiveTimingsThroughSDK(t *testing.T) {
	runApplyWithLiveTimings(t, "")
}

// The same complete apply, answered instantly until the signed host
// installation starts and at live provider speeds from there to closure, so
// the host stages, the host session, monitoring, DR and closure are reached
// at live speed inside the cloud plan's one-hour bound even if the whole
// apply at live speed takes longer.
func TestApplyApprovedDeploymentHostStagesWithLiveTimingsThroughSDK(t *testing.T) {
	runApplyWithLiveTimings(t, "signed host installation")
}

// The same complete apply, answered instantly until the host session starts
// (initialization, protection and activation) and at live provider speeds
// from there through monitoring, DR, the application firewall and closure.
// With TestApplyApprovedDeploymentHostStagesWithLiveTimingsThroughSDK (live
// from the signed host installation) and the fully live test (which reaches
// the host stages within its hour) every stage runs at live speed in one of
// the three, each inside the cloud plan's one-hour bound.
func TestApplyApprovedDeploymentSessionStagesWithLiveTimingsThroughSDK(t *testing.T) {
	runApplyWithLiveTimings(t, "initialization, protection and activation")
}

// A deployment that recovers a lost environment, at live provider speeds for
// what only a recovery does: the copy of the backup and the three recovery
// commands. Its restore takes longer than any evidence stays valid, so every
// later step must observe the world again.
//
// It uses half of liveCallLatency. At the full value a lock renewal takes
// about 24 s and a session's re-approval more than 90 s; over live attempts
// 181 to 187, some 2,300 renewals had medians of 9 to 13 s and the slowest of
// 117 re-approvals took 49 s.
func TestApplyRecoveryWithLiveTimingsThroughSDK(t *testing.T) {
	var provider *recoveryStorageProvider
	testRecoverySource, testRecoveryRestoreTime = recoverySourceOnce(t, &provider), 12*time.Minute
	testRecoveryProgress = func(next string) { setRecoverySpeed(strings.HasPrefix(next, "recover-")) }
	t.Cleanup(func() { testRecoverySource, testRecoveryRestoreTime, testRecoveryProgress = nil, 0, nil })
	runApplyWithLiveTimings(t, "recovery copy", func(f deploymentApplySDKFixture) {
		provider.next = f.Client.googleIdentity.base
		f.Client.googleIdentity.base = provider
	})
}

// runApplyWithLiveTimings runs the complete public apply with production
// evidence lifetimes (and, at live speed throughout, Troubleshooter pacing). With liveFrom empty
// every provider call of the apply is at live speed; otherwise calls answer
// instantly until the stage liveFrom starts.
func runApplyWithLiveTimings(t *testing.T, liveFrom string, prepare ...func(deploymentApplySDKFixture)) {
	withLiveTimings(t)
	// Build the plan, approval and provider fixture almost at once: in
	// production they are earlier commands, and at live speed their fixture
	// calls would age the approval's fixture time before the apply starts. A
	// nanosecond latency still selects the live CLI's lifetimes (10-minute
	// evidence, 60-minute price quotes) in the fixture builders. Provider
	// speed is switched to live where the apply (or liveFrom) begins.
	providerLatencyNanos.Store(1)
	liveEmulationLatencyNanos.Store(0)
	// The guard leaves the plan's remaining hour for the failure diagnostics.
	saved, savedSession := publicApplyHangGuard, hostSessionFixtureLimit
	publicApplyHangGuard = 57 * time.Minute
	// The fixture host keeps its session connection as long as a real host
	// keeps the session request, not the fast fixtures' 4 minutes.
	hostSessionFixtureLimit = hostsession.MaxDuration
	t.Cleanup(func() { publicApplyHangGuard, hostSessionFixtureLimit = saved, savedSession })
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactoryWithApply(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-volume-enroll"}, func(t *testing.T, f deploymentApplySDKFixture) {
		if f.Client.evidenceTTL != observation.MaxEvidenceLifetime || f.Client.pricingTTL != observation.MaxPricingEvidenceLifetime {
			t.Fatal("live timings must use the production evidence lifetimes", f.Client.evidenceTTL, f.Client.pricingTTL)
		}
		for _, change := range prepare {
			change(f)
		}
		// Production paces Troubleshooter requests; the composite fake lifts it.
		// Only an apply at live speed throughout keeps the production pacing:
		// instantly answered stages burst far above any live request rate, and
		// the shared pacer cannot be swapped while workers read it.
		if liveFrom == "" {
			unpaced := sharedTroubleshooterPacer
			sharedTroubleshooterPacer = &troubleshooterPacer{window: troubleshooterWindow, limit: troubleshooterWindowLimit}
			t.Cleanup(func() { sharedTroubleshooterPacer = unpaced })
		}
		began := time.Now()
		stageBegan := began
		if liveFrom == "" {
			providerLatencyNanos.Store(int64(liveCallLatency))
			liveEmulationLatencyNanos.Store(int64(liveCallLatency))
		} else {
			providerLatencyNanos.Store(0)
		}
		publicApplyStageHook = func(stage string) {
			now := time.Now()
			t.Logf("live-timings stage %q starts at %.1fs (previous stage took %.1fs)", stage, now.Sub(began).Seconds(), now.Sub(stageBegan).Seconds())
			stageBegan = now
			if testRecoverySource != nil {
				setRecoverySpeed(stage == liveFrom)
			} else if stage == liveFrom {
				providerLatencyNanos.Store(int64(liveCallLatency))
				liveEmulationLatencyNanos.Store(int64(liveCallLatency))
			}
		}
		t.Cleanup(func() { publicApplyStageHook = nil })
		// Registered before the run: the shared fixture fails the test itself
		// (host peer, apply boundary) before control returns here.
		t.Cleanup(func() {
			if t.Failed() {
				logLiveJournalTimes(t, f.Options.Directory.Path(), began)
			}
		})
		result, reached, err := runPublicApplyHostFixture(t, f, applyActivatedPeer(f.State.SDK), func() { seedApplyEscrowReadiness(t, f); seedApplyCompletion(t, f) })
		t.Logf("live-timings apply took %s; reached %d stages; last stage took %.1fs", time.Since(began).Round(time.Second), len(reached), time.Since(stageBegan).Seconds())
		want := []string{"control storage", "environment ownership", "network, router, address and identities", "administrative firewall", "boot and data disks", "private VM", "host resource access", "signed host installation", "data volume", "host runtime", "credential escrow", "protected backup storage", "host metric grant", "controller enrollment", "initialization, protection and activation", "host metrics and alert policies", "independent DR copy", "application firewall", "closure and lock release"}
		if testRecoverySource != nil {
			want = slices.Insert(want, slices.Index(want, "protected backup storage")+1, "recovery copy")
		}
		if liveFrom != "" && !slices.Contains(want, liveFrom) {
			t.Fatal("unknown live-timings stage", liveFrom)
		}
		if err != nil || !slices.Equal(result.Completed, want) || !slices.Equal(reached, want) || result.Completion == nil || result.Monitoring == nil || result.DRTransfer == nil || result.ApplicationFirewall == nil {
			t.Fatal("public completion", reached, result.Completed, err)
		}
		verifyApplyActivationRecords(t, f)
		verifyApplyCompletion(t, f, result)
	})
}

// setRecoverySpeed makes a recovery's own steps as slow as measured live ones
// and everything else instant.
func setRecoverySpeed(live bool) {
	latency := int64(0)
	if live {
		latency = int64(liveCallLatency / 2)
	}
	providerLatencyNanos.Store(latency)
	liveEmulationLatencyNanos.Store(latency)
}

// logLiveJournalTimes logs when each durable record of the failed apply was
// last written (seconds since the apply began), to show where a live-speed
// stage spent its time. Record names are fixed kinds and operation IDs.
func logLiveJournalTimes(t *testing.T, directory string, began time.Time) {
	t.Helper()
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Log("live-timings journal listing", err)
		return
	}
	type record struct {
		at   time.Duration
		name string
	}
	var records []record
	for _, entry := range entries {
		info, err := os.Lstat(filepath.Join(directory, entry.Name()))
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		records = append(records, record{info.ModTime().Sub(began), entry.Name()})
	}
	sort.Slice(records, func(i, j int) bool { return records[i].at < records[j].at })
	lines := make([]string, 0, len(records))
	for _, r := range records {
		lines = append(lines, fmt.Sprintf("%8.1fs %s", r.at.Seconds(), r.name))
	}
	t.Logf("live-timings journal records (seconds since the apply began):\n%s", strings.Join(lines, "\n"))
}
