// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import _ "embed"

// sdkWorkerProgram is the fixed persistent read worker (see process.go).
//
//go:embed sdk_worker.py
var sdkWorkerProgram string
