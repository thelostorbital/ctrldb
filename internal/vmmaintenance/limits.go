// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package vmmaintenance

import "time"

// ReviewValidity is the longest a VM maintenance review, and the consent that
// approves it, stays valid after the review is created. Owner decision
// 6 Dec 2026: 60 minutes (was 30), because a restart at measured provider
// speed takes about 32-36 minutes after consent. Every power step still runs
// behind its own fresh provider check, so consent age does not stand in for
// current cost, recovery or VM evidence.
const ReviewValidity = 60 * time.Minute

// MaxRestartDuration bounds one restart: the controller session, its open
// host stream (which may outlive its login certificate, owner decision
// 5 Dec 2026), the IAP tunnel carrying it and the agent's session on the VM.
// Owner decision 6 Dec 2026: 45 minutes (was 30).
const MaxRestartDuration = 45 * time.Minute
