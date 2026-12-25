// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

//go:build race

package gcp

// raceSlowdown scales test-only hang guards in race-instrumented builds, which
// run Go code several times slower. Owner decision 2026-11-28: normal builds
// keep their original limits; product deadlines, leases and evidence windows
// are never scaled.
const raceSlowdown = 3
