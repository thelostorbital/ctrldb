// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package vmmaintenance

import "time"

// ReviewValidity is the longest a VM maintenance review, and the consent that
// approves it, stays valid after the review is created. Owner decision
// 24 Dec 2026: 90 minutes (was 60), because a restart may take up to
// MaxRestartDuration after consent. Every power step still runs
// behind its own fresh provider check, so consent age does not stand in for
// current cost, recovery or VM evidence.
const ReviewValidity = 90 * time.Minute

// MaxRestartDuration bounds one restart: the controller session, its open
// host stream (which may outlive its login certificate, owner decision
// 5 Dec 2026), the IAP tunnel carrying it and the agent's session on the VM.
// Owner decision 24 Dec 2026: 75 minutes (was 45). At measured provider speed
// a restart takes about 38 minutes plus one PITR span: PBM closes the first
// chunk after PITR resumes one full span later, and the restart completes only
// once that chunk is stored and copied. The database is back before that wait.
const MaxRestartDuration = 75 * time.Minute

// MaxRestartPITRSpanMinutes is the longest PITR span (oplogSpanMin) a restart
// supports, so that its wait for the first new chunk fits MaxRestartDuration.
// A restart with a longer span is refused before anything is changed (owner
// decision 24 Dec 2026).
const MaxRestartPITRSpanMinutes = 20

// RecoveryProbeInterval and MaxRecoveryProbes pace that wait. Together they
// must outlast the longest supported span: PBM needs a little more than one
// span, and the host refuses any probe past the maximum.
const (
	RecoveryProbeInterval = 20 * time.Second
	MaxRecoveryProbes     = 64
)

// SupportsRestartPITRSpan reports whether a restart can wait for one chunk.
func SupportsRestartPITRSpan(minutes int64) bool {
	return minutes >= 1 && minutes <= MaxRestartPITRSpanMinutes
}
