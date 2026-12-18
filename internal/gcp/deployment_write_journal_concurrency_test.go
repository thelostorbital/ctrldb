// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/control"
)

// The storage gate's journal is appended by stage code while the ownership
// actor's renewals and the custody refresh re-read it from another goroutine.
// Before records had their own lock this was an unsynchronized map write
// against a map iteration (review of 4 Dec 2026); the race detector fails this
// test without it.
func TestDeploymentWriteJournalAppendsWhileAnotherGoroutineRevalidates(t *testing.T) {
	local, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(local, 0700) != nil {
		t.Fatal("state directory", err)
	}
	directory, err := control.NewStateDirectory(local)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(directory.Path())
	if err != nil {
		t.Fatal(err)
	}
	journal := &deploymentWriteJournalFiles{directory: directory, directoryInfo: info, prefix: "deployment-storage-admission-op-1111111111111111", records: map[string]deploymentLockJournalFile{}}
	if journal.write("review", struct{ Schema string }{"ReviewV1"}) != nil {
		t.Fatal("first record")
	}
	stop := make(chan struct{})
	var readers sync.WaitGroup
	for range 4 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if !journal.unchanged() {
					t.Error("journal changed under a concurrent append")
					return
				}
				if _, ok := journal.record("review"); !ok || len(journal.data("review")) == 0 {
					t.Error("saved record not readable during appends")
					return
				}
			}
		}()
	}
	for index := range 40 {
		if err := journal.write("stage-"+strconv.Itoa(index), struct{ Index int }{index}); err != nil {
			t.Error("append", index, err)
			break
		}
	}
	close(stop)
	readers.Wait()
	if _, ok := journal.record("stage-39"); !ok || !journal.unchanged() {
		t.Fatal("appended records lost")
	}
}
