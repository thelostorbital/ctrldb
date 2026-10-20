// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

func enableTestProviderTrace(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "provider-trace.jsonl")
	if err := EnableProviderTrace(path); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		providerTrace.mu.Lock()
		_ = providerTrace.file.Close()
		providerTrace.file, providerTrace.path = nil, ""
		providerTrace.mu.Unlock()
	})
	if EnableProviderTrace(path) != nil {
		t.Fatal("re-enabling the same trace path refused")
	}
	if EnableProviderTrace(path+".other") == nil {
		t.Fatal("second trace path accepted")
	}
	return path
}

func readProviderTrace(t *testing.T, path string) []providerTraceRecord {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	var records []providerTraceRecord
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		var record providerTraceRecord
		if err := json.Unmarshal(scanner.Bytes(), &record); err != nil {
			t.Fatal(err)
		}
		records = append(records, record)
	}
	return records
}

func TestProviderTraceRecordsCallsWithoutAccountOrUnlistedOutput(t *testing.T) {
	root, python := fakeWorkerSDK(t, fakeGcloudMain)
	path := enableTestProviderTrace(t)
	ctx := context.Background()
	account := "--account=operator@example.invalid"
	// Process path: compute output is kept, storage content output is not.
	plain, err := newProcessBoundary(filepath.Join(root, "bin", "gcloud"), validProcessEnvironment())
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"compute", "networks", "describe", "1", account}, {"storage", "cat", "gs://example/object", account}} {
		request := cliRequest(args...)
		request.Executable = plain.configuredExecutable
		if _, err := plain.Run(ctx, request); err != nil {
			t.Fatal(err)
		}
	}
	// Worker path and an embedded program, whose arguments are digested.
	boundary := workerBoundary(t, root, python)
	request := cliRequest("storage", "buckets", "describe", "gs://example", account)
	request.Executable = boundary.configuredExecutable
	if _, err := boundary.Run(ctx, request); err != nil {
		t.Fatal(err)
	}
	program := cliRequest("-I", "-S", "-c", "print('ok')", root, `{"account":"operator@example.invalid","secret":"synthetic"}`)
	if _, err := runPinnedProcess(ctx, program, python, boundary.environment); err != nil {
		t.Fatal(err)
	}
	records := readProviderTrace(t, path)
	if len(records) != 4 {
		t.Fatal("trace records", len(records))
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "operator@example.invalid") || strings.Contains(string(raw), "synthetic") || strings.Contains(string(raw), "print(") {
		t.Fatal("trace kept the account, program text or program arguments")
	}
	compute, content, worker, embedded := records[0], records[1], records[2], records[3]
	if compute.Path != "process" || compute.Stdout != "process: compute networks describe 1 --account=<account>\n" || compute.Command[4] != "--account=<account>" {
		t.Fatal("compute call not recorded", compute)
	}
	if content.Stdout != "" || content.StdoutBytes == 0 || content.StdoutSHA256 == "" {
		t.Fatal("storage content output kept or not digested", content)
	}
	if worker.Path != "worker" || worker.Stdout != "" || worker.ExitCode != 0 {
		t.Fatal("worker call not recorded", worker)
	}
	if embedded.Path != "worker" || len(embedded.Command) != 2 || !strings.HasPrefix(embedded.Command[0], "sdk-program:") || !strings.HasPrefix(embedded.Command[1], "argv:") || embedded.Stdout != "" {
		t.Fatal("embedded program not digested", embedded)
	}
}

func TestProviderTraceAppendsAcrossInvocationsAndRefusesUnsafeFiles(t *testing.T) {
	path := enableTestProviderTrace(t)
	traceProvider([]string{"compute", "first"}, "", "process", time.Now(), runner.Result{}, nil)
	// A later CLI invocation (plan, cost, approval, apply) reopens the same file.
	providerTrace.mu.Lock()
	_ = providerTrace.file.Close()
	providerTrace.file, providerTrace.path = nil, ""
	providerTrace.mu.Unlock()
	if err := EnableProviderTrace(path); err != nil {
		t.Fatal("existing private trace not reopened", err)
	}
	traceProvider([]string{"compute", "second"}, "", "process", time.Now(), runner.Result{}, nil)
	if records := readProviderTrace(t, path); len(records) != 2 || records[0].Command[1] != "first" || records[1].Command[1] != "second" {
		t.Fatal("trace not appended", records)
	}
	providerTrace.mu.Lock()
	_ = providerTrace.file.Close()
	providerTrace.file, providerTrace.path = nil, ""
	providerTrace.mu.Unlock()
	dir := t.TempDir()
	link := filepath.Join(dir, "link.jsonl")
	if os.Symlink(path, link) != nil {
		t.Fatal("symlink fixture")
	}
	if EnableProviderTrace(link) == nil {
		t.Fatal("symlinked trace accepted")
	}
	shared := filepath.Join(dir, "shared.jsonl")
	if os.WriteFile(shared, nil, 0o644) != nil {
		t.Fatal("shared fixture")
	}
	if EnableProviderTrace(shared) == nil {
		t.Fatal("non-private trace accepted")
	}
	missing := filepath.Join(dir, "missing.jsonl")
	dangling := filepath.Join(dir, "dangling.jsonl")
	if err := os.Symlink(missing, dangling); err != nil {
		t.Fatal(err)
	}
	if EnableProviderTrace(dangling) == nil {
		t.Fatal("dangling trace link accepted")
	}
	if _, err := os.Lstat(missing); !os.IsNotExist(err) {
		t.Fatal("trace creation followed dangling link", err)
	}
	if EnableProviderTrace(dir) == nil {
		t.Fatal("directory accepted as trace")
	}
	if EnableProviderTrace(path) != nil {
		t.Fatal("trace not re-enabled for cleanup")
	}
}

func TestProviderTraceRejectsDescriptorOrPathSubstitution(t *testing.T) {
	dir := t.TempDir()
	paths := []string{filepath.Join(dir, "original"), filepath.Join(dir, "replacement")}
	var info []os.FileInfo
	for _, path := range paths {
		if err := os.WriteFile(path, []byte("unchanged"), 0o600); err != nil {
			t.Fatal(err)
		}
		value, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		info = append(info, value)
	}
	if !providerTraceFileMatches(nil, info[0], info[0]) || !providerTraceFileMatches(info[0], info[0], info[0]) {
		t.Fatal("same private file refused")
	}
	for _, observed := range [][3]os.FileInfo{
		{info[0], info[1], info[1]},
		{info[0], info[0], info[1]},
		{nil, info[0], info[1]},
		{info[0], nil, info[0]},
		{info[0], info[0], nil},
	} {
		if providerTraceFileMatches(observed[0], observed[1], observed[2]) {
			t.Fatal("changed trace identity accepted")
		}
	}
}
