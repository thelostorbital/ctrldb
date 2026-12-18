// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import "testing"

// provision verify after a completed apply (healthy, drift and refusal cases)
// at live provider speeds. The apply itself runs at fixture speed: its own
// live-speed behaviour is a separate test, and only verify is measured here.
func TestDeploymentVerifyWithLiveTimingsThroughSDK(t *testing.T) {
	if !selectedAlone(t) {
		t.Skip("live timings: run alone (cloud-test/plans/sprint-teardown-verify-live.json)")
	}
	runDeploymentVerifySDK(t, func(t *testing.T) {
		setProviderLatency(t, liveCallLatency)
		withIdentityReuse(t)
	})
}
