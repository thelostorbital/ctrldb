// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

// Package hostsession holds limits shared by the controller and the VM for
// one host initialization session (apply or restore rehearsal).
package hostsession

import "time"

// MaxDuration bounds one host session request, from controller enrollment to
// its expiry: the controller's session, the request the host validates, the
// host runner unit and the MongoDB/PBM containers it starts. Coordinator
// decision under owner delegation, 6 Dec 2026: 45 minutes (was 30), matching
// the VM restart limit, because at measured provider speed (about 1.5 s per
// call) the apply host session did not reach activation within 30 minutes
// (live-timings runs fe6593f8 and a46b118f). 10 Dec 2026: 90 minutes (was
// 45). Live attempt 115 reached the access step 42 minutes after enrollment
// (host initialization 15, escrow 9, PBM storage 13), leaving 3 minutes for
// access, the backup with its first 15-minute PITR slice and activation.
// Every check inside the session keeps its own window.
const MaxDuration = 90 * time.Minute
