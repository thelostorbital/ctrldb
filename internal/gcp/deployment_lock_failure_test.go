// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	_ "embed"
)

//go:embed testdata/deployment_lock_failure_test.py
var deploymentLockFailureTestProgram string
