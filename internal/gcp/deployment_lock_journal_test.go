// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

type lockJournalFixture struct {
	journal  *deploymentLockWriteJournal
	boundary *processBoundary
	runtime  sdkRuntime
	now      time.Time
	raw      []byte
	marker   string
}

func newLockJournalFixture(t *testing.T, mode string) lockJournalFixture {
	t.Helper()
	directoryPath, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directoryPath, 0700); err != nil {
		t.Fatal(err)
	}
	directory, err := control.NewStateDirectory(directoryPath)
	if err != nil {
		t.Fatal(err)
	}
	target := deploymentLockInsertTargetFixture(t)
	now := fixedClock()
	j, err := prepareDeploymentLockWriteJournal(directory, target, now, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	request, _ := target.requestJSON()
	var w struct {
		CRC32C string `json:"crc32c"`
	}
	if json.Unmarshal(request, &w) != nil {
		t.Fatal("fixture")
	}
	raw, err := json.Marshal(map[string]any{"bucket": target.Bucket, "name": target.Object, "generation": "124", "metageneration": "1", "size": strconv.Itoa(len(target.Content)), "crc32c": w.CRC32C, "timeCreated": now.Format(time.RFC3339Nano), "contentType": "application/json"})
	if err != nil {
		t.Fatal(err)
	}
	if mode == "partial" {
		raw = []byte(`{"generation":`)
	}
	if mode == "diagnostic" || mode == "diagnostic-zero-exit" {
		raw = []byte(`{"schema":"DeploymentObjectWriteFailureV1","category":"http","httpStatus":503,"outcome":"unknown"}`)
	}
	boundary := mustProcessBoundary(t, helperExecutable(t))
	dir := t.TempDir()
	python := filepath.Join(dir, "python")
	marker := filepath.Join(dir, "dispatched")
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
	script := "#!/bin/sh\nprintf '%s' " + quote(string(raw)) + "\nprintf x >> " + quote(marker) + "\n"
	switch mode {
	case "partial", "diagnostic":
		script += "exit 23\n"
	case "stderr":
		script += "printf SYNTHETIC_SECRET >&2\n"
	case "persistence":
		script += "mkdir " + quote(j.path("response")) + "\n"
	case "cancel":
		script += "while :; do sleep 1; done\n"
	}
	if err := os.WriteFile(python, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(python)
	if err != nil {
		t.Fatal(err)
	}
	runtime := sdkRuntime{root: filepath.Dir(filepath.Dir(boundary.resolvedExecutable)), python: python, pythonInfo: info}
	return lockJournalFixture{j, boundary, runtime, now, raw, marker}
}

func (f lockJournalFixture) execute(ctx context.Context) ([]byte, control.ObjectDescriptor, error) {
	return f.journal.execute(ctx, f.boundary, f.runtime, func() time.Time { return f.now })
}

func TestDeploymentLockJournalPersistsOriginalSubmissionOnce(t *testing.T) {
	f := newLockJournalFixture(t, "")
	raw, descriptor, err := f.execute(context.Background())
	if err != nil || !bytes.Equal(raw, f.raw) || !descriptor.MatchesContent(f.journal.target.Content) {
		t.Fatal("submission", err)
	}
	for _, kind := range []string{"intent", "response", "submission"} {
		info, err := os.Stat(f.journal.path(kind))
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("private evidence missing", kind, err)
		}
	}
	var response struct {
		Response                         []byte
		TransportSucceeded, ContextEnded bool
	}
	data, err := os.ReadFile(f.journal.path("response"))
	if err != nil || json.Unmarshal(data, &response) != nil || !bytes.Equal(response.Response, f.raw) || !response.TransportSucceeded || response.ContextEnded {
		t.Fatal("original response not retained", err)
	}
	if _, _, err := f.execute(context.Background()); err == nil {
		t.Fatal("redispatch")
	}
	if _, err := prepareDeploymentLockWriteJournal(f.journal.directory, f.journal.target, f.now, f.now.Add(time.Minute)); err == nil {
		t.Fatal("reopened intent")
	}
	marker, err := os.ReadFile(f.marker)
	if err != nil || string(marker) != "x" {
		t.Fatal("retry", err)
	}
}

func TestDeploymentLockJournalRejectsChangedIntentBeforeDispatch(t *testing.T) {
	for _, fault := range []string{"rewrite", "replace", "permissions", "directory", "response", "canceled", "expired", "rollback"} {
		t.Run(fault, func(t *testing.T) {
			f := newLockJournalFixture(t, "")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "rewrite":
				if err := os.WriteFile(f.journal.path("intent"), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			case "replace":
				path := f.journal.path("intent")
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(path, path+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
			case "permissions":
				if err := os.Chmod(f.journal.path("intent"), 0644); err != nil {
					t.Fatal(err)
				}
			case "directory":
				path := f.journal.directory.Path()
				if err := os.Rename(path, path+"-old"); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.RemoveAll(path + "-old") })
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			case "response":
				if err := os.WriteFile(f.journal.path("response"), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			case "canceled":
				cancel()
			case "expired":
				f.now = f.now.Add(time.Minute)
			case "rollback":
				f.now = f.now.Add(-time.Second)
			}
			if _, _, err := f.execute(ctx); err == nil {
				t.Fatal("invalid attempt admitted")
			}
			if _, err := os.Stat(f.marker); !os.IsNotExist(err) {
				t.Fatal("provider dispatched", err)
			}
		})
	}
}

func TestDeploymentLockJournalPreservesAmbiguityBeforeInterpretation(t *testing.T) {
	for _, mode := range []string{"partial", "diagnostic", "diagnostic-zero-exit", "stderr", "persistence", "expired", "rollback", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			f := newLockJournalFixture(t, mode)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			type result struct {
				raw        []byte
				descriptor control.ObjectDescriptor
				err        error
			}
			done := make(chan result, 1)
			calls := 0
			clock := func() time.Time {
				calls++
				if calls >= 3 {
					if mode == "expired" {
						return f.now.Add(2 * time.Minute)
					}
					if mode == "rollback" {
						return f.now.Add(-time.Second)
					}
				}
				return f.now
			}
			go func() {
				raw, d, err := f.journal.execute(ctx, f.boundary, f.runtime, clock)
				done <- result{raw, d, err}
			}()
			if mode == "cancel" {
				deadline := time.Now().Add(5 * time.Second)
				for {
					// The marker file exists a moment before its byte is
					// written; cancel only after the dispatch is recorded.
					if marker, err := os.ReadFile(f.marker); err == nil && len(marker) > 0 {
						break
					}
					if time.Now().After(deadline) {
						t.Fatal("dispatch not observed")
					}
					time.Sleep(5 * time.Millisecond)
				}
				cancel()
			}
			var r result
			select {
			case r = <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("attempt did not terminate")
			}
			if r.err != errDeploymentLockInsert || !bytes.Equal(r.raw, f.raw) || r.descriptor.Generation != 0 {
				t.Fatal("ambiguous result", r.err)
			}
			if mode != "persistence" {
				data, err := os.ReadFile(f.journal.path("response"))
				if err != nil {
					t.Fatal(err)
				}
				var v struct{ Response []byte }
				if json.Unmarshal(data, &v) != nil || !bytes.Equal(v.Response, f.raw) || bytes.Contains(data, []byte("SYNTHETIC_SECRET")) {
					t.Fatal("forensic response lost or secret leaked")
				}
			}
			if _, err := os.Stat(f.journal.path("submission")); !os.IsNotExist(err) {
				t.Fatal("ambiguity marked submitted", err)
			}
			if _, _, err := f.execute(context.Background()); err == nil {
				t.Fatal("retried ambiguity")
			}
			marker, err := os.ReadFile(f.marker)
			if err != nil || string(marker) != "x" {
				t.Fatal("not single dispatch", err, string(marker))
			}
		})
	}
}

func TestDeploymentLockJournalConcurrentAttemptsDispatchAtMostOnce(t *testing.T) {
	f := newLockJournalFixture(t, "")
	var wait sync.WaitGroup
	successes := make(chan bool, 2)
	for i := 0; i < 2; i++ {
		wait.Add(1)
		go func() { defer wait.Done(); _, _, err := f.execute(context.Background()); successes <- err == nil }()
	}
	wait.Wait()
	close(successes)
	count := 0
	for ok := range successes {
		if ok {
			count++
		}
	}
	if count != 1 {
		t.Fatal("incorrect success count", count)
	}
	marker, err := os.ReadFile(f.marker)
	if err != nil || string(marker) != "x" {
		t.Fatal("concurrent dispatch", err)
	}
}

func TestDeploymentLockJournalSlotDoesNotDependOnReplacementContent(t *testing.T) {
	f := newLockJournalFixture(t, "")
	target := f.journal.target
	record, err := control.ParseLockRecordV2(target.Content)
	if err != nil {
		t.Fatal(err)
	}
	record.CLIVersion = "0.1.2-dev"
	_, target.Content, err = control.SealLockRecordV2(record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := prepareDeploymentLockWriteJournal(f.journal.directory, target, f.now, f.now.Add(time.Minute)); err == nil {
		t.Fatal("different body bypassed existing intent")
	}
	original, err := os.ReadFile(f.journal.path("intent"))
	if err != nil || !bytes.Equal(original, f.journal.records["intent"].data) {
		t.Fatal("original intent replaced", err)
	}
}

func TestDeploymentLockJournalConcurrentIntentCreationHasOneWinner(t *testing.T) {
	f := newLockJournalFixture(t, "")
	// A fresh private test directory, independent of the fixture's existing slot.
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
	var wait sync.WaitGroup
	results := make(chan bool, 2)
	for i := 0; i < 2; i++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			_, err := prepareDeploymentLockWriteJournal(directory, f.journal.target, f.now, f.now.Add(time.Minute))
			results <- err == nil
		}()
	}
	wait.Wait()
	close(results)
	count := 0
	for ok := range results {
		if ok {
			count++
		}
	}
	if count != 1 {
		t.Fatal("exclusive publication failed", count)
	}
}
