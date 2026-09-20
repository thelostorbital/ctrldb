// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func sdkInsertArguments() []string {
	return []string{"storage", "buckets", "create", "gs://example-project-control", "--location=us-central1",
		"--uniform-bucket-level-access", "--public-access-prevention", "--default-storage-class=STANDARD",
		"--account=operator@example.invalid", "--project=example-project", "--quiet", "--verbosity=error",
		"--labels=ctrldb-operation=op-0123456789abcdef"}
}

func TestSDKBucketInsertRejectsUnboundOrExpandedRequests(t *testing.T) {
	args := sdkInsertArguments()
	target, err := parseSDKBucketInsertTarget(args)
	if err != nil || target.Name != "example-project-control" || target.SoftDeleteSeconds != 0 {
		t.Fatal(target, err)
	}
	withSoftDelete := append(append([]string(nil), args...), "--soft-delete-duration=2592000s")
	if target, err := parseSDKBucketInsertTarget(withSoftDelete); err != nil || target.SoftDeleteSeconds != controlSoftDeleteSeconds {
		t.Fatal(target, err)
	}
	for name, mutate := range map[string]func([]string) []string{
		"missing":         func(v []string) []string { return v[:len(v)-1] },
		"duplicate":       func(v []string) []string { v[12] = v[4]; return v },
		"endpoint":        func(v []string) []string { v[12] = "--endpoint=https://example.invalid"; return v },
		"credential":      func(v []string) []string { v[12] = "--access-token-file=/tmp/token"; return v },
		"public":          func(v []string) []string { v[6] = "--public-access-prevention=inherited"; return v },
		"scheme":          func(v []string) []string { v[3] = "https://example.invalid"; return v },
		"label injection": func(v []string) []string { v[12] += ",unexpected=value"; return v },
		"location":        func(v []string) []string { v[4] = "--location=global"; return v },
		"duration":        func(v []string) []string { return append(v, "--soft-delete-duration=1s") },
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseSDKBucketInsertTarget(mutate(append([]string(nil), args...))); err == nil {
				t.Fatal("unsafe SDK insert accepted")
			}
		})
	}
}

func TestSDKBucketBridgePinsInterpreterAndKeepsProgramFixed(t *testing.T) {
	executable := helperExecutable(t)
	boundary := mustProcessBoundary(t, executable)
	directory := t.TempDir()
	python := filepath.Join(directory, "python")
	// This fixture models the executable boundary only. SDK request types are
	// checked separately against the installed SDK; no provider claim is made.
	script := "#!/bin/sh\n[ \"$1\" = '-I' ] || exit 9\n[ \"$2\" = '-S' ] || exit 9\n[ \"$3\" = '-c' ] || exit 9\nprintf '%s' 'fixed-bridge-ok'\n"
	if err := os.WriteFile(python, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(python)
	if err != nil {
		t.Fatal(err)
	}
	runtime := sdkBucketRuntime{root: filepath.Dir(filepath.Dir(boundary.resolvedExecutable)), python: python, pythonInfo: info}
	target, err := parseSDKBucketInsertTarget(sdkInsertArguments())
	if err != nil {
		t.Fatal(err)
	}
	request := validProcessRequest(executable)
	result, err := boundary.runSDKBucketInsert(context.Background(), request, runtime, target)
	if err != nil || string(result.Stdout) != "fixed-bridge-ok" {
		t.Fatal("bridge failed", err)
	}
	retention, err := parseSDKRetentionTarget(retentionSDKArguments("configure"))
	if err != nil {
		t.Fatal(err)
	}
	result, err = boundary.runSDKBucketRetention(context.Background(), request, runtime, retention)
	if err != nil || string(result.Stdout) != "fixed-bridge-ok" {
		t.Fatal("retention bridge failed", err)
	}
	record := sdkRecordReadTarget{Account: "operator@example.invalid", Project: "example-project", Bucket: "example-project-audit", Object: "operations/example/record.json", Mode: "get"}
	result, err = boundary.runSDKRecordRead(context.Background(), request, runtime, record)
	if err != nil || string(result.Stdout) != "fixed-bridge-ok" {
		t.Fatal("record bridge failed", err)
	}
	replacement := python + "-replacement"
	if err := os.WriteFile(replacement, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, python); err != nil {
		t.Fatal(err)
	}
	if _, err := boundary.runSDKBucketInsert(context.Background(), request, runtime, target); err == nil {
		t.Fatal("replaced interpreter executed")
	}
	if _, err := boundary.runSDKBucketRetention(context.Background(), request, runtime, retention); err == nil {
		t.Fatal("retention used replaced interpreter")
	}
	if _, err := boundary.runSDKRecordRead(context.Background(), request, runtime, record); err == nil {
		t.Fatal("record reader used replaced interpreter")
	}

}

// Opt-in installed-SDK discovery is read-only: it never invokes Insert or a
// provider API. The path is supplied by the operator, not embedded in fixtures.
func TestSDKBucketRuntimeInstalled(t *testing.T) {
	executable := os.Getenv("CTRLDB_VERIFY_SDK_PATH")
	if executable == "" {
		t.Skip("set CTRLDB_VERIFY_SDK_PATH for installed SDK verification")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	work := privateTempDir(t)
	client, err := NewStorageClient(StorageClientOptions{GcloudPath: executable, SearchPath: os.Getenv("PATH"),
		Home: home, CloudSDKConfig: filepath.Join(home, ".config", "gcloud"), Locale: "en_US.UTF-8",
		CommandTimeout: time.Minute, WorkDirectory: work, Clock: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	boundary := client.boundary.(*storageSDKBoundary)
	if err := boundary.prepareBucketCreation(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !boundary.runtime.matches(boundary.process) {
		t.Fatal("SDK runtime not pinned")
	}
}
