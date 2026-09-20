// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

// Metadata only. An operator must explicitly select the project, account,
// bucket and absent test prefix. No object data or provider response is logged.
func TestLiveSDKRecordMetadata(t *testing.T) {
	bucket := os.Getenv("CTRLDB_LIVE_RECORD_BUCKET")
	if bucket == "" {
		t.Skip("live record metadata verification not requested")
	}
	account, project := os.Getenv("CTRLDB_LIVE_ACCOUNT"), os.Getenv("CTRLDB_LIVE_PROJECT")
	prefix := os.Getenv("CTRLDB_LIVE_RECORD_ABSENT_PREFIX")
	target := sdkRecordReadTarget{Account: account, Project: project, Bucket: bucket, Prefix: prefix, Mode: "list"}
	if !target.valid() {
		t.Fatal("explicit record read target required")
	}
	executable := os.Getenv("CTRLDB_VERIFY_SDK_PATH")
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal("home unavailable")
	}
	sdk := os.Getenv("CLOUDSDK_CONFIG")
	if sdk == "" {
		sdk = filepath.Join(home, ".config", "gcloud")
	}
	client, err := NewStorageClient(StorageClientOptions{GcloudPath: executable, SearchPath: filepath.Dir(executable) + string(os.PathListSeparator) + os.Getenv("PATH"), Home: home, CloudSDKConfig: sdk, Locale: "C.UTF-8", CommandTimeout: time.Minute, WorkDirectory: privateTempDir(t), Clock: time.Now})
	if err != nil {
		t.Fatal("storage client rejected")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	run := func(args []string) runner.Result {
		args = append(args, "--account="+account, "--project="+project, "--quiet", "--verbosity=error")
		result, err := client.boundary.Run(ctx, runner.Request{Executable: executable, Arguments: args, Environment: client.environment, Timeout: time.Minute, StdoutLimitBytes: storageStdoutLimit, StderrLimitBytes: storageStderrLimit})
		if err != nil {
			t.Fatal("SDK metadata request failed", err)
		}
		return result
	}
	result := run([]string{"storage", "objects", "list", bucketURL(bucket), "--filter=name~^" + prefix, "--format=" + objectNameProjection})
	names, err := parseAuditObjectNames(result.Stdout)
	if err != nil || len(names) != 0 {
		t.Fatal("test prefix is not proven empty")
	}
	name := prefix + "absent-record.json"
	result = run([]string{"storage", "objects", "list", objectURL(bucket, name), "--format=" + objectDescribeProjection})
	_, exists, err := parseObjectDescriptor(result.Stdout, bucket, name)
	if err != nil || exists {
		t.Fatal("404 absence not proven")
	}
	t.Log("verified empty-prefix listing and exact-object absence; no mutations")
	if object := os.Getenv("CTRLDB_LIVE_RECORD_OBJECT"); object != "" {
		result = run([]string{"storage", "objects", "list", objectURL(bucket, object), "--format=" + objectDescribeProjection})
		descriptor, exists, err := parseObjectDescriptor(result.Stdout, bucket, object)
		if err != nil || !exists || descriptor.Generation == 0 || descriptor.TimeCreated.IsZero() {
			t.Fatal("current object metadata incomplete", err)
		}
		t.Log("verified current object generation, checksum, size and creation time; no object content read")
	}
}
