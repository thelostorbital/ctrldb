// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

//go:build !race

package gcp

// raceSlowdown is 1 outside race builds: test hang guards keep their original
// limits. See race_scale_race_test.go.
const raceSlowdown = 1
