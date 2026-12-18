// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

func releaseJournal(t *testing.T) *deploymentWriteJournalFiles {
	t.Helper()
	local, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(local, 0700) != nil {
		t.Fatal("state directory")
	}
	directory, err := control.NewStateDirectory(local)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(local)
	if err != nil {
		t.Fatal(err)
	}
	return &deploymentWriteJournalFiles{directory: directory, directoryInfo: info, prefix: "deployment-storage-admission-op-0123456789abcdef", records: map[string]deploymentLockJournalFile{}}
}

func TestLeaseReleaseRequiresClosureTerminalIntent(t *testing.T) {
	held := &control.BootstrapLockHandleV2{Record: control.LockRecordV2{State: control.LockStateHeld}}
	released := &control.LockRecordV2{State: control.LockStateReleased}
	renewal := &control.LockRecordV2{State: control.LockStateHeld}
	journal := releaseJournal(t)
	if !leaseTransitionAdmitted(journal, "op-0123456789abcdef", nil, nil) || !leaseTransitionAdmitted(journal, "op-0123456789abcdef", held, renewal) {
		t.Fatal("acquisition or renewal refused")
	}
	if leaseTransitionAdmitted(journal, "op-0123456789abcdef", held, released) {
		t.Fatal("release admitted before closure intent")
	}
	intent := struct {
		Schema, OperationID string
		RecordedAt          time.Time
	}{"DeploymentTerminalIntentV1", "op-0123456789abcdef", time.Now().UTC()}
	if journal.write("deployment-terminal-intent", intent) != nil {
		t.Fatal("intent")
	}
	if !leaseTransitionAdmitted(journal, "op-0123456789abcdef", held, released) {
		t.Fatal("release refused after closure intent")
	}
	for name, attempt := range map[string]func() bool{
		"other operation": func() bool { return leaseTransitionAdmitted(journal, "op-fedcba9876543210", held, released) },
		"no acquisition":  func() bool { return leaseTransitionAdmitted(journal, "op-0123456789abcdef", nil, released) },
		"released owner": func() bool {
			return leaseTransitionAdmitted(journal, "op-0123456789abcdef", &control.BootstrapLockHandleV2{Record: control.LockRecordV2{State: control.LockStateReleased}}, released)
		},
		"unknown state": func() bool {
			return leaseTransitionAdmitted(journal, "op-0123456789abcdef", held, &control.LockRecordV2{State: "stale"})
		},
		"no journal": func() bool { return leaseTransitionAdmitted(nil, "op-0123456789abcdef", held, released) },
	} {
		if attempt() {
			t.Fatal(name, "admitted")
		}
	}
}
