// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"testing"
	"time"
)

// Live attempt 111: the host spent about 20 seconds writing the CA and one
// application secret, so a permit ending 30 seconds after the custody check
// expired before the first user was created. The permit now covers the host's
// own four-minute ceiling, within the host verifier's five-minute maximum,
// and never outlives the authorized window or the request.
func TestAccessPermitCoversHostWorkWithinAuthorizedBounds(t *testing.T) {
	observed := time.Date(2026, 12, 10, 8, 17, 13, 0, time.UTC)
	far := observed.Add(time.Hour)
	if got := accessPermitValidUntil(observed, far, far); !got.Equal(observed.Add(5 * time.Minute)) {
		t.Fatal("unbounded permit lifetime", got)
	}
	if got := accessPermitValidUntil(observed, far, far); !got.After(observed.Add(30*time.Second + 4*time.Minute)) {
		t.Fatal("permit ends before a dispatched host step can reach its own ceiling", got)
	}
	authorized := observed.Add(107 * time.Second)
	if got := accessPermitValidUntil(observed, authorized, far); !got.Equal(authorized) {
		t.Fatal("permit outlives the authorized window", got)
	}
	expires := observed.Add(90 * time.Second)
	if got := accessPermitValidUntil(observed, far, expires); !got.Equal(expires) {
		t.Fatal("permit outlives the request", got)
	}
}

// Live attempt 115: the permit was issued 2 minutes 53 seconds before the
// admission window ended and the host needed about 3 minutes. Issuing waits
// for a renewed window long enough for the run; a short fixture window needs
// three quarters of itself, so renewal still lets it issue.
func TestAccessPermitWaitsForWindowCoveringTheRun(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 38, 47, 0, time.UTC)
	lease := 5 * time.Minute
	if accessPermitCoversRun(now.Add(2*time.Minute+53*time.Second), now, lease) {
		t.Fatal("permit issued with less than the measured run left")
	}
	if !accessPermitCoversRun(now.Add(4*time.Minute+30*time.Second), now, lease) {
		t.Fatal("renewed window refused")
	}
	if !accessPermitCoversRun(now.Add(accessPermitMinimumRun), now, 10*time.Minute) {
		t.Fatal("exact minimum refused")
	}
	if accessPermitCoversRun(now.Add(44*time.Second), now, time.Minute) || !accessPermitCoversRun(now.Add(45*time.Second), now, time.Minute) {
		t.Fatal("short window not scaled to three quarters")
	}
}
