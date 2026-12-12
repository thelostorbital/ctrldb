// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"net/http"
	"sync"
	"testing"
	"time"
)

// Approved apply from control storage through credential escrow (four signed
// writes, readbacks and the seal) and protected home and DR backup storage
// (tags, buckets, IAM, deny policies), with original custody and replay
// refusal checked, at live provider speeds.
func TestApprovedBackupStorageWithLiveTimingsThroughSDK(t *testing.T) {
	withLiveTimings(t)
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactory(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-volume-backup"})
}

// The same chain, at live provider speeds only from the first escrow secret
// creation: the earlier stages (whose live speed other tests cover) take over
// an hour at live speed, beyond the race profile's one-hour limit. The
// fixture is built at 1 ns latency so it keeps the production evidence and
// price-quote lifetimes.
func TestApprovedBackupStorageFromEscrowWithLiveTimingsThroughSDK(t *testing.T) {
	withLiveTimings(t)
	providerLatencyNanos.Store(1)
	liveEmulationLatencyNanos.Store(1)
	var once sync.Once
	hook := func(r *http.Request) {
		if r.URL.Host == "secretmanager.googleapis.com" && r.Method == http.MethodPost {
			once.Do(func() {
				providerLatencyNanos.Store(int64(liveCallLatency))
				liveEmulationLatencyNanos.Store(int64(liveCallLatency))
				t.Logf("live timings from the first escrow secret creation (%s)", time.Now().UTC().Format(time.RFC3339))
			})
		}
	}
	savedComposite, savedEmulation := compositeRequestHook, emulationRequestHook
	compositeRequestHook, emulationRequestHook = hook, hook
	t.Cleanup(func() { compositeRequestHook, emulationRequestHook = savedComposite, savedEmulation })
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactory(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-volume-backup"})
	if providerLatency() != liveCallLatency {
		t.Fatal("escrow never created a secret; live timings never started")
	}
}
