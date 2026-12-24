// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/control"
)

// The restart renews its signed request in the background while other work
// writes records to the same journal. A check that ran during a write must
// neither refuse the journal nor read the record map unlocked.
func TestMaintenanceJournalStaysValidWhileRecordsAreWritten(t *testing.T) {
	path, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	directory, err := control.NewStateDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(directory.Path())
	if err != nil {
		t.Fatal(err)
	}
	j := &deploymentWriteJournalFiles{directory: directory, directoryInfo: info, prefix: "maintenance-race", records: map[string]deploymentLockJournalFile{}}
	written := make(chan error, 1)
	go func() {
		for index := range 200 {
			if err := j.write(fmt.Sprintf("record-%03d", index), struct{ Index int }{index}); err != nil {
				written <- err
				return
			}
		}
		written <- nil
	}()
	for done := false; !done; {
		select {
		case err := <-written:
			if err != nil {
				t.Fatal(err)
			}
			done = true
		default:
		}
		if !maintenanceJournalUnchanged(j) || maintenanceJournalDigest(j) == "" {
			t.Fatal("journal refused while one of its own records was being written")
		}
	}
	if err := os.WriteFile(j.path("foreign"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if maintenanceJournalUnchanged(j) || maintenanceJournalDigest(j) != "" {
		t.Fatal("foreign record accepted")
	}
}
