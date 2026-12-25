// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

// Diagnostics retain only code locations and real timestamps, never arguments
// or credentials. Reading this clock does not extend any production deadline.
func maintenanceSDKDiagnosticClock(t *testing.T) func() time.Time {
	t.Helper()
	var mu sync.Mutex
	var calls []string
	t.Cleanup(func() {
		if t.Failed() {
			mu.Lock()
			defer mu.Unlock()
			for _, call := range calls {
				t.Log("maintenance clock:", call)
			}
		}
	})
	return func() time.Time {
		now := time.Now()
		_, file, line, _ := runtime.Caller(1)
		if !strings.HasPrefix(filepath.Base(file), "vm_maintenance") && filepath.Base(file) != "deployment_vm_maintenance_request.go" {
			return now
		}
		mu.Lock()
		calls = append(calls, fmt.Sprintf("%s:%d %s", filepath.Base(file), line, now.UTC().Format(time.RFC3339Nano)))
		if len(calls) > 120 {
			calls = calls[len(calls)-120:]
		}
		mu.Unlock()
		return now
	}
}

func TestRestartLifecycleRejectsMissingCustody(t *testing.T) {
	now := time.Now().UTC()
	for _, client := range []*ReadClient{nil, {}, {clock: func() time.Time { return now }, boundary: &processBoundary{}}} {
		result, err := client.RestartOriginalVM(context.Background(), OriginalVMRestartLifecycleOptions{})
		if err == nil || result.Released || len(result.Completion) != 0 {
			t.Fatal("missing restart custody accepted")
		}
	}
	for _, capability := range []*originalVMRestartCompletion{nil, {}, {
		data:       []byte(`{"Schema":"OriginalVMRestartCompletedV1"}`),
		verifiedAt: now, healthAt: now, until: now.Add(time.Minute),
	}} {
		if result, err := capability.result(now); err == nil || len(result) != 0 {
			t.Fatal("serialized completion granted release authority")
		}
	}
}

func TestMaintenanceReleaseRejectsSerializedTerminalIntentBeforeProvider(t *testing.T) {
	f := newMaintenanceSessionFixture(t, "restart")
	c, _, _ := hostDiskReadFixture(t)
	c.clock = f.clock
	storage, err := openReleasedDeploymentStorage(c, f.approval, f.h.basis.source.directory)
	if err != nil {
		t.Fatal(err)
	}
	held, _, _, err := f.manager.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	next, err := control.ReleasedLockRecordV2(held.Record, "v0.0.0-test")
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.journal.write("deployment-terminal-intent", struct{ Schema, OperationID string }{
		"DeploymentTerminalIntentV1", f.approval.Scope().OperationID,
	}); err != nil {
		t.Fatal(err)
	}
	if !leaseTransitionAdmitted(storage.journal, f.approval.Scope().OperationID, &held, &next) {
		t.Fatal("test did not reach the maintenance-specific release gate")
	}
	prior := processTrace
	calls := 0
	processTrace = func([]string, string) { calls++ }
	defer func() { processTrace = prior }()
	_, receipt, until, err := storage.RevalidateLockStore(context.Background(), f.approval, &held, &next)
	if err == nil || len(receipt) != 0 || !until.IsZero() || calls != 0 {
		t.Fatal("serialized terminal intent granted provider release authority", err, calls)
	}
}
