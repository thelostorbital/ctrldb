// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import "testing"

// A restore rehearsal review of a completed deployment (its records, the
// home bucket listing and backup metadata, the restore target's inventory,
// boot source and metadata, and the target's price) at live provider speeds.
func TestRestoreReviewWithLiveTimingsThroughSDK(t *testing.T) {
	withLiveTimings(t)
	runRestoreReviewSDK(t, "none")
}
