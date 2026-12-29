// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import "testing"

// A complete disposable teardown (control storage custody, lock, every
// reviewed deletion including a VM deletion that runs like a stop, terminal
// intent, verified release) at live provider speeds. Teardown is what runs
// after a failed live attempt, so it must fit real Google Cloud latency.
func TestDeploymentTeardownWithLiveTimingsThroughSDK(t *testing.T) {
	withLiveTimings(t)
	runTeardownCompleteSDK(t)
}

// A failed disposable apply closed and then torn down (close review, verified
// lock release, closure record, teardown of the verified resources, release)
// at live provider speeds.
func TestFailedDisposableApplyCloseWithLiveTimingsThroughSDK(t *testing.T) {
	withLiveTimings(t)
	runFailedApplyCloseSDK(t)
}
