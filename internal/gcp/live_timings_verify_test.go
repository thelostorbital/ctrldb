// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import "testing"

// provision verify after a completed apply (healthy, drift and refusal cases)
// at live provider speeds.
func TestDeploymentVerifyWithLiveTimingsThroughSDK(t *testing.T) {
	withLiveTimings(t)
	runDeploymentVerifySDK(t)
}
