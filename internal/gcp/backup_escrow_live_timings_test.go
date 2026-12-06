// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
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
