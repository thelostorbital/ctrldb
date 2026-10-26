// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	_ "embed"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

//go:embed testdata/deployment_lock_failure_test.py
var deploymentLockFailureTestProgram string

func TestDeploymentLockFailureDiagnosticDoesNotLeakOrRetry(t *testing.T) {
	root, python := fakeWorkerSDK(t, fakeGcloudMain)
	boundary := workerBoundary(t, root, python)
	request := runner.Request{
		Arguments: []string{"-I", "-S", "-c", deploymentLockFailureTestProgram, deploymentLockInsertProgram},
		Timeout:   10 * time.Second, StdoutLimitBytes: 1024, StderrLimitBytes: 1024,
	}
	result, err := runPinnedProcess(context.Background(), request, python, boundary.environment)
	if err != nil || string(result.Stdout) != "lock failure diagnostics passed\n" || result.Stderr.String() != "" {
		t.Fatal("diagnostic harness failed", err, result.Stderr.String())
	}
}
