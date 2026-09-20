// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

type sdkBucketInsertTarget struct {
	OperationID       string `json:"operationId"`
	Account           string `json:"account"`
	Project           string `json:"project"`
	Name              string `json:"name"`
	Location          string `json:"location"`
	SoftDeleteSeconds int64  `json:"softDeleteSeconds"`
}

func (target sdkBucketInsertTarget) valid() bool {
	return storageOperationIDPattern.MatchString(target.OperationID) && accountPattern.MatchString(target.Account) && runProjectPattern.MatchString(target.Project) &&
		storageBucketNamePattern.MatchString(target.Name) && runRegionPattern.MatchString(target.Location) &&
		(target.SoftDeleteSeconds == 0 || target.SoftDeleteSeconds == controlSoftDeleteSeconds)
}

type sdkBucketRuntime = sdkRuntime

type storageSDKBoundary struct {
	process *processBoundary
	mutex   sync.Mutex
	runtime sdkBucketRuntime
	request runner.Request
}

func (boundary *storageSDKBoundary) originalBucketResponseAvailable() bool { return true }

// Discovery is read-only and occurs before StorageSession revalidates its
// mutation authorization. Runtime discovery cannot consume that authorization
// window unnoticed before insertion or retention changes.
func (boundary *storageSDKBoundary) prepareBucketCreation(ctx context.Context) error {
	boundary.mutex.Lock()
	defer boundary.mutex.Unlock()
	if boundary.runtime.matches(boundary.process) {
		return nil
	}
	runtime, err := discoverSDKRuntime(ctx, boundary.process, boundary.request)
	if err != nil {
		return err
	}
	boundary.runtime = runtime
	return nil
}

func (boundary *storageSDKBoundary) Run(ctx context.Context, request runner.Request) (runner.Result, error) {
	if isSDKRecordRead(request.Arguments) {
		target, err := parseSDKRecordReadTarget(request.Arguments)
		if err != nil {
			return runner.Result{}, err
		}
		if err := boundary.prepareBucketCreation(ctx); err != nil {
			return runner.Result{}, err
		}
		boundary.mutex.Lock()
		runtime := boundary.runtime
		boundary.mutex.Unlock()
		return boundary.process.runSDKRecordRead(ctx, request, runtime, target)
	}
	if isSDKRetentionRequest(request.Arguments) {
		target, err := parseSDKRetentionTarget(request.Arguments)
		if err != nil {
			return runner.Result{}, err
		}
		boundary.mutex.Lock()
		runtime := boundary.runtime
		boundary.mutex.Unlock()
		return boundary.process.runSDKBucketRetention(ctx, request, runtime, target)
	}
	if len(request.Arguments) < 3 || !equalStrings(request.Arguments[:3], []string{"storage", "buckets", "create"}) {
		return boundary.process.Run(ctx, request)
	}
	target, err := parseSDKBucketInsertTarget(request.Arguments)
	if err != nil {
		return runner.Result{}, err
	}
	boundary.mutex.Lock()
	runtime := boundary.runtime
	boundary.mutex.Unlock()
	return boundary.process.runSDKBucketInsert(ctx, request, runtime, target)
}

func parseSDKBucketInsertTarget(args []string) (sdkBucketInsertTarget, error) {
	invalid := storageError(StorageFailureInvalid, "SDK bucket insert target")
	if len(args) != 13 && len(args) != 14 {
		return sdkBucketInsertTarget{}, invalid
	}
	if !equalStrings(args[:3], []string{"storage", "buckets", "create"}) || !strings.HasPrefix(args[3], "gs://") {
		return sdkBucketInsertTarget{}, invalid
	}
	values := make(map[string]string)
	for _, arg := range args[4:] {
		key, value, _ := strings.Cut(arg, "=")
		if _, duplicate := values[key]; duplicate {
			return sdkBucketInsertTarget{}, invalid
		}
		values[key] = value
	}
	for _, key := range []string{"--uniform-bucket-level-access", "--public-access-prevention", "--quiet"} {
		if value, exists := values[key]; !exists || value != "" {
			return sdkBucketInsertTarget{}, invalid
		}
		delete(values, key)
	}
	if values["--default-storage-class"] != "STANDARD" || values["--verbosity"] != "error" {
		return sdkBucketInsertTarget{}, invalid
	}
	delete(values, "--default-storage-class")
	delete(values, "--verbosity")
	target := sdkBucketInsertTarget{Account: values["--account"], Project: values["--project"], Name: strings.TrimPrefix(args[3], "gs://"), Location: values["--location"]}
	delete(values, "--account")
	delete(values, "--project")
	delete(values, "--location")
	label := values["--labels"]
	if !strings.HasPrefix(label, "ctrldb-operation=") {
		return sdkBucketInsertTarget{}, invalid
	}
	target.OperationID = strings.TrimPrefix(label, "ctrldb-operation=")
	delete(values, "--labels")
	if value, exists := values["--soft-delete-duration"]; exists {
		if value != strconv.FormatInt(controlSoftDeleteSeconds, 10)+"s" {
			return sdkBucketInsertTarget{}, invalid
		}
		target.SoftDeleteSeconds = controlSoftDeleteSeconds
		delete(values, "--soft-delete-duration")
	}
	if len(values) != 0 || !target.valid() {
		return sdkBucketInsertTarget{}, invalid
	}
	return target, nil
}

func newStorageSDKBoundary(process *processBoundary, executable string, environment []runner.EnvironmentVariable, timeout time.Duration) *storageSDKBoundary {
	return &storageSDKBoundary{process: process, request: runner.Request{Executable: executable,
		Environment: append([]runner.EnvironmentVariable(nil), environment...), Timeout: timeout,
		StdoutLimitBytes: storageStdoutLimit, StderrLimitBytes: storageStderrLimit}}
}
