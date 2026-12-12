// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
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
	if permitCoversRun(now.Add(2*time.Minute+53*time.Second), now, lease, accessPermitMinimumRun) {
		t.Fatal("permit issued with less than the measured run left")
	}
	if !permitCoversRun(now.Add(4*time.Minute+30*time.Second), now, lease, accessPermitMinimumRun) {
		t.Fatal("renewed window refused")
	}
	if !permitCoversRun(now.Add(accessPermitMinimumRun), now, 10*time.Minute, accessPermitMinimumRun) {
		t.Fatal("exact minimum refused")
	}
	if permitCoversRun(now.Add(44*time.Second), now, time.Minute, accessPermitMinimumRun) || !permitCoversRun(now.Add(45*time.Second), now, time.Minute, accessPermitMinimumRun) {
		t.Fatal("short window not scaled to three quarters")
	}
}

// Live attempt 118 (11 Dec 2026): the custody reads took about 13 seconds and
// the backup permit ended 30 seconds after them, one second before the host's
// final check. The permit now lasts the host verifier's maximum from the
// observation, and issuing waits for a window that leaves the host its run.
func TestBackupPermitLeavesTheHostItsRun(t *testing.T) {
	observed := time.Date(2026, 12, 11, 0, 48, 16, 0, time.UTC)
	issued := observed.Add(19 * time.Second)
	lease := 5 * time.Minute
	if !permitCoversRun(observed.Add(hostoperation.PBMBackupPermitLifetime), issued, lease, backupPermitMinimumRun) {
		t.Fatal("permit issued late in its 20-second window does not cover the host run")
	}
	if permitCoversRun(observed.Add(30*time.Second), issued, lease, backupPermitMinimumRun) {
		t.Fatal("attempt 118 permit accepted")
	}
	if backupPermitMinimumRun < hostmongo.PBMBackupDispatchWindow+15*time.Second {
		t.Fatal("minimum run shorter than the host check and its dispatch window")
	}
	// Issued at the end of its 20-second window, the permit still leaves the
	// minimum run.
	if hostoperation.PBMBackupPermitLifetime-20*time.Second < backupPermitMinimumRun {
		t.Fatal("permit lifetime cannot leave the minimum run")
	}
}
