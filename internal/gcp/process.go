// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

// Package gcp contains typed Google Cloud adapters. Process creation is sealed
// in this file; callers outside this package receive provider operations rather
// than an argv execution capability.
package gcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/thelostorbital/ctrldb/internal/redact"
	"github.com/thelostorbital/ctrldb/internal/runner"
)

const processWaitDelay = 2 * time.Second

type processFailureKind uint8

const (
	processFailureInvalid processFailureKind = iota + 1
	processFailureStart
	processFailureExit
	processFailureTimeout
	processFailureCanceled
	processFailureStdoutLimit
	processFailureStderrLimit
)

type processFailure struct {
	kind     processFailureKind
	exitCode int
}

func (failure *processFailure) Error() string {
	switch failure.kind {
	case processFailureInvalid:
		return "gcp process request rejected"
	case processFailureStart:
		return "gcp process could not start"
	case processFailureExit:
		return fmt.Sprintf("gcp process exited unsuccessfully with status %d", failure.exitCode)
	case processFailureTimeout:
		return "gcp process timed out"
	case processFailureCanceled:
		return "gcp process was canceled"
	case processFailureStdoutLimit:
		return "gcp process stdout exceeded its limit"
	case processFailureStderrLimit:
		return "gcp process stderr exceeded its limit"
	default:
		return "gcp process failed"
	}
}

// processBoundary is deliberately unexported. Later provider adapters in this
// package may use it, but no caller can obtain a general-purpose executor.
type processBoundary struct {
	configuredExecutable string
	resolvedExecutable   string
	executableInfo       os.FileInfo
	environment          []string
}

var _ runner.Runner = (*processBoundary)(nil)

func newProcessBoundary(executable string, environment []runner.EnvironmentVariable) (*processBoundary, error) {
	validationRequest := runner.Request{
		Executable:       executable,
		Environment:      environment,
		Timeout:          time.Second,
		StdoutLimitBytes: 1,
		StderrLimitBytes: 1,
	}
	if err := runner.ValidateRequest(validationRequest); err != nil {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	if !filepath.IsAbs(executable) || filepath.Clean(executable) != executable || filepath.Base(executable) != "gcloud" {
		return nil, &processFailure{kind: processFailureInvalid}
	}

	resolved, err := filepath.EvalSymlinks(executable)
	if err != nil || !filepath.IsAbs(resolved) || filepath.Clean(resolved) != resolved {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	resolvedRequest := validationRequest
	resolvedRequest.Executable = resolved
	if err := runner.ValidateRequest(resolvedRequest); err != nil || filepath.Base(resolved) != "gcloud" {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return nil, &processFailure{kind: processFailureInvalid}
	}

	environmentStrings, err := runner.EnvironmentStrings(validationRequest)
	if err != nil {
		return nil, &processFailure{kind: processFailureInvalid}
	}

	return &processBoundary{
		configuredExecutable: executable,
		resolvedExecutable:   resolved,
		executableInfo:       info,
		environment:          append([]string(nil), environmentStrings...),
	}, nil
}

func (boundary *processBoundary) Run(ctx context.Context, request runner.Request) (runner.Result, error) {
	if boundary == nil || ctx == nil {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	if err := runner.ValidateRequest(request); err != nil {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	environment, err := runner.EnvironmentStrings(request)
	if err != nil || request.Executable != boundary.configuredExecutable || !equalStrings(environment, boundary.environment) {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	if !boundary.executableIdentityMatches() {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}

	return runPinnedProcess(ctx, request, boundary.resolvedExecutable, boundary.environment)
}

// Only the sealed gcloud boundary and fixed embedded SDK bridges call this.
func runPinnedProcess(ctx context.Context, request runner.Request, executable string, environment []string) (runner.Result, error) {
	return runPinnedProcessCapture(ctx, request, executable, environment, "")
}

// providerLatency is added before every provider process. It is zero in
// production; latency tests set it to reproduce measured live round trips.
var providerLatency time.Duration

// processTrace, when set by a test, observes every provider process before it
// starts. It is nil in production.
var processTrace func(arguments []string, mutation string)

// Only fixed insertion transports retain bounded stdout after an ambiguous
// process failure. Read-only and generic commands keep discarding failure output.
//
// mutation names the kind of provider resource an insertion transport may
// change ("" for reads); it invalidates the dependency checks of that kind.
func runPinnedProcessCapture(ctx context.Context, request runner.Request, executable string, environment []string, mutation string) (result runner.Result, err error) {
	if providerTraceEnabled() {
		path, startedAt := "process", time.Now()
		defer func() { traceProvider(request.Arguments, mutation, path, startedAt, result, err) }()
		return runPinnedProcessTraced(ctx, request, executable, environment, mutation, &path)
	}
	return runPinnedProcessTraced(ctx, request, executable, environment, mutation, nil)
}

// runPinnedProcessTraced runs one provider call; path, when non-nil, is set to
// "worker" if a persistent worker served it.
func runPinnedProcessTraced(ctx context.Context, request runner.Request, executable string, environment []string, mutation string, path *string) (runner.Result, error) {
	retainInsertionOutput := mutation != ""
	if retainInsertionOutput {
		noteProviderMutation(mutation)
	}
	if processTrace != nil {
		processTrace(request.Arguments, mutation)
	}
	if providerLatency > 0 {
		select {
		case <-ctx.Done():
		case <-time.After(providerLatency):
		}
	}
	runContext, cancel := context.WithTimeout(ctx, request.Timeout)
	defer cancel()

	// Supply pacing only to the fixed Troubleshooter bridges. Their original
	// source remains the dispatch identity; the prefix is controller-owned.
	paced := len(request.Arguments) >= 5 && request.Arguments[0] == "-I" && request.Arguments[1] == "-S" && request.Arguments[2] == "-c" && troubleshooterProgram(request.Arguments[3])
	if paced {
		request.Arguments = slices.Clone(request.Arguments)
		request.Arguments[3] = troubleshooterQuotaPrelude + request.Arguments[3]
	}

	// Reads of an enabled pinned SDK run in a persistent worker; it falls back
	// to this process path whenever the worker cannot serve the request.
	if !retainInsertionOutput {
		if pool, request2, ok := routeSDKWorker(executable, environment, request.Arguments); ok {
			if result, err, served := pool.run(runContext, request, request2); served {
				if path != nil {
					*path = "worker"
				}
				return result, err
			}
		}
	}
	stdout := newBoundedCapture(request.StdoutLimitBytes)
	stderr := newBoundedCapture(request.StderrLimitBytes)

	command := exec.CommandContext(runContext, executable, request.Arguments...)
	command.Env = append([]string(nil), environment...)
	if paced {
		pipes, pipeErr := newTroubleshooterPipes(runContext, sharedTroubleshooterPacer)
		if pipeErr != nil {
			return runner.Result{}, &processFailure{kind: processFailureStart}
		}
		defer pipes.close()
		command.ExtraFiles = pipes.childFiles()
	}
	command.Stdin = nil
	command.Stdout = stdout
	command.Stderr = stderr
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	command.WaitDelay = processWaitDelay
	command.Cancel = func() error {
		if command.Process == nil {
			return os.ErrProcessDone
		}
		err := syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}

	startedAt := time.Now().UTC()
	runErr := command.Run()
	parentContextErr := ctx.Err()
	runContextErr := runContext.Err()
	endedAt := time.Now().UTC()
	result := processResult(command, stdout, stderr, startedAt, endedAt, runErr)

	failure := func() runner.Result {
		if retainInsertionOutput && !stdout.exceeded {
			result.Stderr = redact.Sanitize("")
			return result
		}
		return failureResult(result)
	}
	if kind := processContextFailure(runErr, parentContextErr, runContextErr); kind != 0 {
		return failure(), &processFailure{kind: kind}
	}
	if stdout.exceeded {
		return failure(), &processFailure{kind: processFailureStdoutLimit}
	}
	if stderr.exceeded {
		result.Stderr = redact.Sanitize("")
		return failure(), &processFailure{kind: processFailureStderrLimit}
	}
	if runErr != nil {
		var exitError *exec.ExitError
		if errors.As(runErr, &exitError) {
			return failure(), &processFailure{kind: processFailureExit, exitCode: exitError.ExitCode()}
		}
		return failure(), &processFailure{kind: processFailureStart}
	}

	return result, nil
}

func (boundary *processBoundary) executableIdentityMatches() bool {
	resolved, err := filepath.EvalSymlinks(boundary.configuredExecutable)
	if err != nil || resolved != boundary.resolvedExecutable {
		return false
	}
	info, err := os.Stat(resolved)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 &&
		os.SameFile(boundary.executableInfo, info)
}

func processContextFailure(runErr, parentContextErr, runContextErr error) processFailureKind {
	// A context may expire after a child has already completed successfully.
	// Only a failed command can have been terminated by its run context.
	if runErr == nil {
		return 0
	}
	if errors.Is(parentContextErr, context.DeadlineExceeded) {
		return processFailureTimeout
	}
	if parentContextErr != nil {
		return processFailureCanceled
	}
	if runContextErr != nil {
		return processFailureTimeout
	}
	return 0
}

func processResult(
	command *exec.Cmd,
	stdout *boundedCapture,
	stderr *boundedCapture,
	startedAt time.Time,
	endedAt time.Time,
	runErr error,
) runner.Result {
	exitCode := 0
	if runErr != nil {
		exitCode = -1
		if command.ProcessState != nil {
			exitCode = command.ProcessState.ExitCode()
		}
	}
	diagnostics := redact.Sanitize("")
	if !stderr.exceeded {
		diagnostics = redact.Sanitize(string(stderr.bytes()))
	}
	return runner.Result{
		ExitCode:     exitCode,
		Stdout:       append([]byte(nil), stdout.bytes()...),
		StdoutSHA256: stdout.digest(),
		Stderr:       diagnostics,
		StderrSHA256: stderr.digest(),
		StartedAt:    startedAt,
		EndedAt:      endedAt,
	}
}

func failureResult(result runner.Result) runner.Result {
	result.Stdout = nil
	return result
}

func equalStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

type boundedCapture struct {
	buffer   bytes.Buffer
	hash     hash.Hash
	limit    int64
	written  int64
	exceeded bool
}

func newBoundedCapture(limit int64) *boundedCapture {
	return &boundedCapture{hash: sha256.New(), limit: limit}
}

func (capture *boundedCapture) Write(value []byte) (int, error) {
	_, _ = capture.hash.Write(value)
	capture.written += int64(len(value))
	remaining := capture.limit - int64(capture.buffer.Len())
	if remaining > 0 {
		length := int64(len(value))
		if length > remaining {
			length = remaining
		}
		_, _ = capture.buffer.Write(value[:length])
	}
	if capture.written > capture.limit {
		capture.exceeded = true
	}
	return len(value), nil
}

func (capture *boundedCapture) bytes() []byte {
	return capture.buffer.Bytes()
}

func (capture *boundedCapture) digest() string {
	return hex.EncodeToString(capture.hash.Sum(nil))
}

// runSDKBucketInsert invokes only the embedded, fixed Storage Insert program.
// Callers cannot supply Python source, a script path, an endpoint, or a verb.
func (boundary *processBoundary) runSDKBucketInsert(ctx context.Context, request runner.Request, runtime sdkBucketRuntime, target sdkBucketInsertTarget) (runner.Result, error) {
	if ctx == nil || runner.ValidateRequest(request) != nil || !runtime.matches(boundary) || !target.valid() {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	environment, err := runner.EnvironmentStrings(request)
	if err != nil || request.Executable != boundary.configuredExecutable || !equalStrings(environment, boundary.environment) {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	request.Arguments = []string{"-I", "-S", "-c", sdkBucketInsertProgram, runtime.root, string(data)}
	return runPinnedProcess(ctx, request, runtime.python, boundary.environment)
}

// runSDKBucketRetention invokes only the closed configure/lock program.
func (boundary *processBoundary) runSDKBucketRetention(ctx context.Context, request runner.Request, runtime sdkBucketRuntime, target sdkBucketRetentionTarget) (runner.Result, error) {
	if ctx == nil || runner.ValidateRequest(request) != nil || !runtime.matches(boundary) || !target.valid() {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	environment, err := runner.EnvironmentStrings(request)
	if err != nil || request.Executable != boundary.configuredExecutable || !equalStrings(environment, boundary.environment) {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	request.Arguments = []string{"-I", "-S", "-c", sdkBucketRetentionProgram, runtime.root, string(data)}
	return runPinnedProcess(ctx, request, runtime.python, boundary.environment)
}

// runSDKRecordRead invokes the fixed metadata/current-prefix reader only.
func (boundary *processBoundary) runSDKRecordRead(ctx context.Context, request runner.Request, runtime sdkBucketRuntime, target sdkRecordReadTarget) (runner.Result, error) {
	if ctx == nil || runner.ValidateRequest(request) != nil || !runtime.matches(boundary) || !target.valid() {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	environment, err := runner.EnvironmentStrings(request)
	if err != nil || request.Executable != boundary.configuredExecutable || !equalStrings(environment, boundary.environment) {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	request.Arguments = []string{"-I", "-S", "-c", sdkRecordReadProgram, runtime.root, string(data)}
	return runPinnedProcess(ctx, request, runtime.python, boundary.environment)
}

// runSDKRoleDelete admits only the embedded conditional IAM deletion program.
func (boundary *processBoundary) runSDKRoleDelete(ctx context.Context, request runner.Request, runtime sdkBucketRuntime, target sdkIAMRoleDeleteTarget) (runner.Result, error) {
	if ctx == nil || runner.ValidateRequest(request) != nil || !runtime.matches(boundary) || !target.valid() {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	environment, err := runner.EnvironmentStrings(request)
	if err != nil || request.Executable != boundary.configuredExecutable || !equalStrings(environment, boundary.environment) {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	request.Arguments = []string{"-I", "-S", "-c", sdkIAMRoleDeleteProgram, runtime.root, string(data)}
	return runPinnedProcess(ctx, request, runtime.python, boundary.environment)
}

// startIAP opens only a port-22 stdio tunnel. It cannot invoke compute ssh,
// modify metadata, import keys, select another port, or run a remote command.
// No public adapter exposes this until provider custody/permission admission is
// connected. Pipe deadlines support the native pinned SSH layer above it.
func (boundary *processBoundary) startIAP(parent context.Context, target iapTarget, expires time.Time) (*iapStream, error) {
	now := time.Now()
	if boundary == nil || parent == nil || parent.Err() != nil || !target.valid() || expires.Location() != time.UTC || !now.Before(expires) || expires.Sub(now) > 30*time.Minute || !boundary.executableIdentityMatches() {
		return nil, errIAPStream
	}
	ctx, cancel := context.WithDeadline(parent, expires)
	inRead, inWrite, err := os.Pipe()
	if err != nil {
		cancel()
		return nil, errIAPStream
	}
	outRead, outWrite, err := os.Pipe()
	if err != nil {
		_ = inRead.Close()
		_ = inWrite.Close()
		cancel()
		return nil, errIAPStream
	}
	command := exec.CommandContext(ctx, boundary.resolvedExecutable, target.arguments()...)
	command.Env = append([]string(nil), boundary.environment...)
	command.Stdin = inRead
	command.Stdout = outWrite
	command.Stderr = &iapDiagnostics{remaining: 64 << 10, cancel: cancel}
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	command.WaitDelay = processWaitDelay
	command.Cancel = func() error {
		if command.Process == nil {
			return os.ErrProcessDone
		}
		err := syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	if command.Start() != nil {
		_ = inRead.Close()
		_ = inWrite.Close()
		_ = outRead.Close()
		_ = outWrite.Close()
		cancel()
		return nil, errIAPStream
	}
	_ = inRead.Close()
	_ = outWrite.Close()
	stream := &iapStream{input: inWrite, output: outRead, target: target, cancel: cancel, done: make(chan struct{})}
	stop := context.AfterFunc(ctx, func() { _ = inWrite.Close(); _ = outRead.Close() })
	go func() {
		result := command.Wait()
		if result != nil || ctx.Err() != nil {
			stream.err = errIAPStream
		}
		stop()
		cancel()
		_ = inWrite.Close()
		close(stream.done)
	}()
	return stream, nil
}

// signOSLoginCertificate is a closed, one-dispatch SDK transport. It is not
// exposed by read-only adapters. Admission, durable intent and original VM
// revalidation must precede its use by a production controller.
func (boundary *processBoundary) signOSLoginCertificate(ctx context.Context, runtime sdkRuntime, target osloginCertificateTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !runtime.matches(boundary) || !target.valid() {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	request := runner.Request{Arguments: []string{"-I", "-S", "-c", osloginCertificateProgram, runtime.root, string(data)}, Timeout: sdkCallTimeout, StdoutLimitBytes: 32 << 10, StderrLimitBytes: 1024}
	result, err := runPinnedProcess(ctx, request, runtime.python, boundary.environment)
	if err != nil || ctx.Err() != nil {
		return nil, errOSLoginCertificate
	}
	return parseOSLoginCertificate(result.Stdout)
}

// insertProvisionedDisk is a closed single-dispatch SDK transport. No read-only
// adapter exposes it. The caller must durably admit and record the attempt
// before invoking it, then retain the returned operation and independently
// verify completion and original disk identity. An error never permits retry.
func (boundary *processBoundary) insertProvisionedDisk(ctx context.Context, runtime sdkRuntime, target sdkDiskInsertTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !runtime.matches(boundary) || !target.valid() {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	request := runner.Request{Arguments: []string{"-I", "-S", "-c", diskInsertProgram, runtime.root, string(data)}, Timeout: sdkCallTimeout, StdoutLimitBytes: 128 << 10, StderrLimitBytes: 1024}
	result, err := runPinnedProcessCapture(ctx, request, runtime.python, boundary.environment, "disk")
	if err != nil || ctx.Err() != nil || result.Stderr.String() != "" {
		return append([]byte(nil), result.Stdout...), errDiskInsert
	}
	return append([]byte(nil), result.Stdout...), nil
}

// insertProvisionedInstance is a single-dispatch transport behind the sealed
// SDK boundary. Admission and a durable creation intent must precede this call.
// It preserves original response bytes even when the process result is unknown.
func (boundary *processBoundary) insertProvisionedInstance(ctx context.Context, runtime sdkRuntime, target sdkInstanceInsertTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !runtime.matches(boundary) || !target.valid() {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	request := runner.Request{Arguments: []string{"-I", "-S", "-c", instanceInsertProgram, runtime.root, string(data)}, Timeout: sdkCallTimeout, StdoutLimitBytes: 128 << 10, StderrLimitBytes: 1024}
	result, err := runPinnedProcessCapture(ctx, request, runtime.python, boundary.environment, "instance")
	if err != nil || ctx.Err() != nil || result.Stderr.String() != "" {
		return append([]byte(nil), result.Stdout...), errInstanceInsert
	}
	return append([]byte(nil), result.Stdout...), nil
}

// deleteProvisionedInstanceByID is a single-dispatch transport, never cleanup
// admission. The only selector is the original numeric VM incarnation. The
// direct response is retained on ambiguous process failure; no retry or name
// fallback is available.
func (boundary *processBoundary) deleteProvisionedInstanceByID(ctx context.Context, runtime sdkRuntime, target sdkInstanceDeleteIDTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !runtime.matches(boundary) || !target.valid() {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	request := runner.Request{Arguments: []string{"-I", "-S", "-c", instanceDeleteIDProgram, runtime.root, string(data)}, Timeout: sdkCallTimeout, StdoutLimitBytes: 128 << 10, StderrLimitBytes: 1024}
	result, err := runPinnedProcessCapture(ctx, request, runtime.python, boundary.environment, "all")
	if err != nil || ctx.Err() != nil || result.Stderr.String() != "" {
		return append([]byte(nil), result.Stdout...), errInstanceDeleteID
	}
	return append([]byte(nil), result.Stdout...), nil
}

// changeOriginalInstancePowerByID is a single-dispatch stop or start, never
// maintenance admission. The only selector is the original numeric VM
// incarnation. The direct response is retained on ambiguous process failure;
// no retry or name fallback is available.
func (boundary *processBoundary) changeOriginalInstancePowerByID(ctx context.Context, runtime sdkRuntime, target sdkInstancePowerIDTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !runtime.matches(boundary) || !target.valid() {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	request := runner.Request{Arguments: []string{"-I", "-S", "-c", instancePowerIDProgram, runtime.root, string(data)}, Timeout: sdkCallTimeout, StdoutLimitBytes: 128 << 10, StderrLimitBytes: 1024}
	result, err := runPinnedProcessCapture(ctx, request, runtime.python, boundary.environment, "all")
	if err != nil || ctx.Err() != nil || result.Stderr.String() != "" {
		return append([]byte(nil), result.Stdout...), errInstancePowerID
	}
	return append([]byte(nil), result.Stdout...), nil
}

// deleteProvisionedDiskByID is a single-dispatch transport, never cleanup
// admission. The only provider selector is the original numeric disk ID.
// Preserve any response on ambiguous process failure; never retry or fall back
// to a disk name.
func (boundary *processBoundary) deleteProvisionedDiskByID(ctx context.Context, runtime sdkRuntime, target sdkDiskDeleteIDTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !runtime.matches(boundary) || !target.valid() {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	request := runner.Request{Arguments: []string{"-I", "-S", "-c", diskDeleteIDProgram, runtime.root, string(data)}, Timeout: sdkCallTimeout, StdoutLimitBytes: 128 << 10, StderrLimitBytes: 1024}
	result, err := runPinnedProcessCapture(ctx, request, runtime.python, boundary.environment, "all")
	if err != nil || ctx.Err() != nil || result.Stderr.String() != "" {
		return append([]byte(nil), result.Stdout...), errDiskDeleteID
	}
	return append([]byte(nil), result.Stdout...), nil
}

// resizeDiskByID is a closed single-dispatch transport, never growth admission.
// It preserves a partial original response and cannot retry or switch to a name.
func (boundary *processBoundary) resizeDiskByID(ctx context.Context, runtime sdkRuntime, target sdkDiskResizeTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !runtime.matches(boundary) || !target.valid() {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	request := runner.Request{Arguments: []string{"-I", "-S", "-c", diskResizeProgram, runtime.root, string(data)}, Timeout: sdkCallTimeout, StdoutLimitBytes: 128 << 10, StderrLimitBytes: 1024}
	result, err := runPinnedProcessCapture(ctx, request, runtime.python, boundary.environment, "all")
	if err != nil || ctx.Err() != nil || result.Stderr.String() != "" {
		return append([]byte(nil), result.Stdout...), errDiskResize
	}
	return append([]byte(nil), result.Stdout...), nil
}

// deleteProvisionedSubnetByID dispatches only the original numeric subnet ID.
// It grants no cleanup admission, never retries, and retains partial response
// bytes on an ambiguous process outcome.
func (boundary *processBoundary) deleteProvisionedSubnetByID(ctx context.Context, runtime sdkRuntime, target sdkSubnetDeleteIDTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !runtime.matches(boundary) || !target.valid() {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	request := runner.Request{Arguments: []string{"-I", "-S", "-c", subnetDeleteIDProgram, runtime.root, string(data)}, Timeout: sdkCallTimeout, StdoutLimitBytes: 128 << 10, StderrLimitBytes: 1024}
	result, err := runPinnedProcessCapture(ctx, request, runtime.python, boundary.environment, "all")
	if err != nil || ctx.Err() != nil || result.Stderr.String() != "" {
		return append([]byte(nil), result.Stdout...), errSubnetDeleteID
	}
	return append([]byte(nil), result.Stdout...), nil
}

// insertProvisionedNetwork is a closed single-dispatch SDK transport. No read-only
// adapter exposes it. The caller must durably admit and record the attempt
// before invoking it, then retain the returned operation and independently
// verify completion and original network identity. An error never permits retry.
func (boundary *processBoundary) insertProvisionedNetwork(ctx context.Context, runtime sdkRuntime, target sdkNetworkInsertTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !runtime.matches(boundary) || !target.valid() {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	request := runner.Request{Arguments: []string{"-I", "-S", "-c", networkInsertProgram, runtime.root, string(data)}, Timeout: sdkCallTimeout, StdoutLimitBytes: 128 << 10, StderrLimitBytes: 1024}
	result, err := runPinnedProcessCapture(ctx, request, runtime.python, boundary.environment, "network")
	if err != nil || ctx.Err() != nil || result.Stderr.String() != "" {
		return append([]byte(nil), result.Stdout...), errNetworkInsert
	}
	return append([]byte(nil), result.Stdout...), nil
}

// insertProvisionedControlBucket preserves the direct response, including
// partial output after cancellation, for the caller's durable outcome record.
// It grants no admission, retry, custody or cleanup authority.
func (boundary *processBoundary) insertProvisionedControlBucket(ctx context.Context, runtime sdkRuntime, target sdkControlBucketInsertTarget) ([]byte, error) {
	return boundary.insertReviewedBucket(ctx, runtime, target, "2592000")
}

func (boundary *processBoundary) insertProvisionedAuditBucket(ctx context.Context, runtime sdkRuntime, target sdkAuditBucketInsertTarget) ([]byte, error) {
	raw, err := boundary.insertReviewedBucket(ctx, runtime, sdkControlBucketInsertTarget(target), "0")
	if err == errControlBucketInsert {
		return raw, errAuditBucketInsert
	}
	return raw, err
}

func (boundary *processBoundary) insertReviewedBucket(ctx context.Context, runtime sdkRuntime, target sdkControlBucketInsertTarget, softDeleteSeconds string) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !runtime.matches(boundary) || !target.validSoftDelete(softDeleteSeconds) {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	request := runner.Request{Arguments: []string{"-I", "-S", "-c", controlBucketInsertProgram, runtime.root, string(data)}, Timeout: sdkCallTimeout, StdoutLimitBytes: 128 << 10, StderrLimitBytes: 1024}
	result, err := runPinnedProcessCapture(ctx, request, runtime.python, boundary.environment, "control")
	if err != nil || ctx.Err() != nil || result.Stderr.String() != "" {
		return append([]byte(nil), result.Stdout...), errControlBucketInsert
	}
	return append([]byte(nil), result.Stdout...), nil
}

// insertDeploymentLock returns the original upload response, including partial
// evidence on process failure. No retries or follow-up reads can substitute for
// that response. The production controller must persist it before interpreting.
func (boundary *processBoundary) insertDeploymentLock(ctx context.Context, runtime sdkRuntime, target sdkDeploymentLockInsertTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !runtime.matches(boundary) || !target.valid() {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	data, err := target.requestJSON()
	if err != nil {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	return boundary.insertDeploymentObject(ctx, runtime, data, "lock")
}

// Only closed lock, initial-policy and audit-owner target renderers call this transport.
// Data is never accepted from a CLI, saved request, or arbitrary upload API.
func (boundary *processBoundary) insertDeploymentObject(ctx context.Context, runtime sdkRuntime, data []byte, kind string) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !runtime.matches(boundary) {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	request := runner.Request{Arguments: []string{"-I", "-S", "-c", deploymentLockInsertProgram, runtime.root, string(data)}, Timeout: sdkCallTimeout, StdoutLimitBytes: 128 << 10, StderrLimitBytes: 1024}
	result, err := runPinnedProcessCapture(ctx, request, runtime.python, boundary.environment, kind)
	if err != nil || ctx.Err() != nil || result.Stderr.String() != "" {
		return append([]byte(nil), result.Stdout...), errDeploymentLockInsert
	}
	return append([]byte(nil), result.Stdout...), nil
}

// insertDeploymentPolicy can create only the two approved initial policy names.
// Approval controls request binding, not admission; the production caller must
// establish ownership, current permissions, spending and cleanup, journal the
// exact intent before dispatch and retain this original response afterward.
func (boundary *processBoundary) insertDeploymentPolicy(ctx context.Context, runtime sdkRuntime, target sdkDeploymentPolicyInsertTarget, at time.Time) ([]byte, error) {
	data, err := target.requestJSON(at)
	if err != nil {
		return nil, errDeploymentPolicyInsert
	}
	raw, err := boundary.insertDeploymentObject(ctx, runtime, data, "control")
	if err != nil {
		return raw, errDeploymentPolicyInsert
	}
	return raw, nil
}

// insertDeploymentAuditOwner accepts only the original creation-bound owner
// intent. Admission and durable intent belong to the controller/provider adapter;
// this transport never retries and returns partial original output on failure.
func (boundary *processBoundary) insertDeploymentAuditOwner(ctx context.Context, runtime sdkRuntime, target sdkDeploymentAuditOwnerInsertTarget, at time.Time) ([]byte, error) {
	data, err := target.requestJSON(at)
	if err != nil {
		return nil, errDeploymentAuditOwnerInsert
	}
	raw, err := boundary.insertDeploymentObject(ctx, runtime, data, "control")
	if err != nil {
		return raw, errDeploymentAuditOwnerInsert
	}
	return raw, nil
}

// deleteProvisionedNetworkByID is a single-dispatch transport, never a cleanup
// admission decision. Its selector is the original numeric incarnation; it
// returns the direct provider operation even if the process outcome is unknown.
// No name-based fallback or automatic retry is available.
func (boundary *processBoundary) deleteProvisionedNetworkByID(ctx context.Context, runtime sdkRuntime, target sdkNetworkDeleteIDTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !runtime.matches(boundary) || !target.valid() {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	request := runner.Request{Arguments: []string{"-I", "-S", "-c", networkDeleteIDProgram, runtime.root, string(data)}, Timeout: sdkCallTimeout, StdoutLimitBytes: 128 << 10, StderrLimitBytes: 1024}
	result, err := runPinnedProcessCapture(ctx, request, runtime.python, boundary.environment, "all")
	if err != nil || ctx.Err() != nil || result.Stderr.String() != "" {
		return append([]byte(nil), result.Stdout...), errNetworkDeleteID
	}
	return append([]byte(nil), result.Stdout...), nil
}

// insertProvisionedSubnet is a closed single-dispatch SDK transport. No read-only
// adapter exposes it. The caller must durably admit and record the attempt
// before invoking it, then retain the returned operation and independently
// verify completion and original subnet and parent identities. An error never permits retry.
func (boundary *processBoundary) insertProvisionedSubnet(ctx context.Context, runtime sdkRuntime, target sdkSubnetInsertTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !runtime.matches(boundary) || !target.valid() {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	request := runner.Request{Arguments: []string{"-I", "-S", "-c", subnetInsertProgram, runtime.root, string(data)}, Timeout: sdkCallTimeout, StdoutLimitBytes: 128 << 10, StderrLimitBytes: 1024}
	result, err := runPinnedProcessCapture(ctx, request, runtime.python, boundary.environment, "network")
	if err != nil || ctx.Err() != nil || result.Stderr.String() != "" {
		return append([]byte(nil), result.Stdout...), errSubnetInsert
	}
	return append([]byte(nil), result.Stdout...), nil
}

// runSDKPricingCatalog admits one closed latest-price USD catalog GET only.
func (boundary *processBoundary) runSDKPricingCatalog(ctx context.Context, request runner.Request, runtime sdkRuntime, target sdkPricingCatalogTarget) (runner.Result, error) {
	if ctx == nil || runner.ValidateRequest(request) != nil || !runtime.matches(boundary) || !target.valid() {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	environment, err := runner.EnvironmentStrings(request)
	if err != nil || request.Executable != boundary.configuredExecutable || !equalStrings(environment, boundary.environment) {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	request.Arguments = []string{"-I", "-S", "-c", sdkPricingCatalogProgram, runtime.root, string(data)}
	return runPinnedProcess(ctx, request, runtime.python, boundary.environment)
}

// runSDKProjectIAM admits one closed project IAM evaluation only.
func (boundary *processBoundary) runSDKProjectIAM(ctx context.Context, request runner.Request, runtime sdkRuntime, target ProjectIAMRequest) (runner.Result, error) {
	if ctx == nil || runner.ValidateRequest(request) != nil || !runtime.matches(boundary) || !target.valid() {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	environment, err := runner.EnvironmentStrings(request)
	if err != nil || request.Executable != boundary.configuredExecutable || !equalStrings(environment, boundary.environment) {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	request.Arguments = []string{"-I", "-S", "-c", sdkProjectIAMProgram, runtime.root, string(data)}
	return runPinnedProcess(ctx, request, runtime.python, boundary.environment)
}

// runSDKBucketNameInventory admits only a bounded, read-only bucket inventory.
func (boundary *processBoundary) runSDKBucketNameInventory(ctx context.Context, request runner.Request, runtime sdkRuntime, target bucketNameInventoryTarget) (runner.Result, error) {
	if ctx == nil || runner.ValidateRequest(request) != nil || !runtime.matches(boundary) || !target.valid() {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	environment, err := runner.EnvironmentStrings(request)
	if err != nil || request.Executable != boundary.configuredExecutable || !equalStrings(environment, boundary.environment) {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	request.Arguments = []string{"-I", "-S", "-c", sdkBucketNameInventoryProgram, runtime.root, string(data)}
	return runPinnedProcess(ctx, request, runtime.python, boundary.environment)
}

// runSDKDiskLabelIAM admits only the closed future-disk label context.
func (boundary *processBoundary) runSDKDiskLabelIAM(ctx context.Context, request runner.Request, runtime sdkRuntime, target diskLabelIAMTarget) (runner.Result, error) {
	if ctx == nil || runner.ValidateRequest(request) != nil || !runtime.matches(boundary) || !target.valid() {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	environment, err := runner.EnvironmentStrings(request)
	if err != nil || request.Executable != boundary.configuredExecutable || !equalStrings(environment, boundary.environment) {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	request.Arguments = []string{"-I", "-S", "-c", sdkDiskLabelIAMProgram, runtime.root, string(data)}
	return runPinnedProcess(ctx, request, runtime.python, boundary.environment)
}

// runSDKNetworkCreateIAM admits only the closed future-network creation context.
func (boundary *processBoundary) runSDKNetworkCreateIAM(ctx context.Context, request runner.Request, runtime sdkRuntime, target networkCreateIAMTarget) (runner.Result, error) {
	if ctx == nil || runner.ValidateRequest(request) != nil || !runtime.matches(boundary) || !target.valid() {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	environment, err := runner.EnvironmentStrings(request)
	if err != nil || request.Executable != boundary.configuredExecutable || !equalStrings(environment, boundary.environment) {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	request.Arguments = []string{"-I", "-S", "-c", sdkNetworkCreateIAMProgram, runtime.root, string(data)}
	return runPinnedProcess(ctx, request, runtime.python, boundary.environment)
}

func (boundary *processBoundary) runSDKSubnetPermissions(ctx context.Context, request runner.Request, runtime sdkRuntime, target subnetPermissionsTarget) (runner.Result, error) {
	if ctx == nil || runner.ValidateRequest(request) != nil || !runtime.matches(boundary) || !target.valid() {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	environment, err := runner.EnvironmentStrings(request)
	if err != nil || request.Executable != boundary.configuredExecutable || !equalStrings(environment, boundary.environment) {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	request.Arguments = []string{"-I", "-S", "-c", sdkSubnetPermissionsProgram, runtime.root, string(data)}
	return runPinnedProcess(ctx, request, runtime.python, boundary.environment)
}

// runSDKIAMContext executes the fixed read-only, boundary-aware permission program.
func (boundary *processBoundary) runSDKIAMContext(ctx context.Context, request runner.Request, runtime sdkRuntime, target sdkIAMContextTarget) (runner.Result, error) {
	if ctx == nil || runner.ValidateRequest(request) != nil || !runtime.matches(boundary) || !target.valid() {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	environment, err := runner.EnvironmentStrings(request)
	if err != nil || request.Executable != boundary.configuredExecutable || !equalStrings(environment, boundary.environment) {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	request.Arguments = []string{"-I", "-S", "-c", sdkIAMContextProgram, runtime.root, string(data)}
	return runPinnedProcess(ctx, request, runtime.python, boundary.environment)
}

// runSDKIdentitySnapshot executes the fixed identity reader and optional exact
// project-attached guard GET. Both variants are read-only and size-bounded.
func (boundary *processBoundary) runSDKIdentitySnapshot(ctx context.Context, request runner.Request, runtime sdkRuntime, target sdkIdentitySnapshotTarget) (runner.Result, error) {
	if ctx == nil || runner.ValidateRequest(request) != nil || !runtime.matches(boundary) || !target.valid() {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	environment, err := runner.EnvironmentStrings(request)
	if err != nil || request.Executable != boundary.configuredExecutable || !equalStrings(environment, boundary.environment) {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	if request.StdoutLimitBytes > 64<<10 {
		request.StdoutLimitBytes = 64 << 10
	}
	request.Arguments = []string{"-I", "-S", "-c", sdkIdentitySnapshotProgram, runtime.root, string(data)}
	return runPinnedProcess(ctx, request, runtime.python, boundary.environment)
}

// runSDKIAMContextBatch executes the fixed read-only, boundary-aware permission program.
func (boundary *processBoundary) runSDKIAMContextBatch(ctx context.Context, request runner.Request, runtime sdkRuntime, target sdkIAMContextBatchTarget) (runner.Result, error) {
	if ctx == nil || runner.ValidateRequest(request) != nil || !runtime.matches(boundary) || !target.valid() {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	environment, err := runner.EnvironmentStrings(request)
	if err != nil || request.Executable != boundary.configuredExecutable || !equalStrings(environment, boundary.environment) {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil || len(data) > 128<<10 {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	if request.StdoutLimitBytes > 128<<10 {
		request.StdoutLimitBytes = 128 << 10
	}
	request.Arguments = []string{"-I", "-S", "-c", sdkIAMContextBatchProgram, runtime.root, string(data)}
	return runPinnedProcess(ctx, request, runtime.python, boundary.environment)
}

// runSDKBackupDenyAccess executes the fixed read-only, exact-policy deny explanation program.
func (boundary *processBoundary) runSDKBackupDenyAccess(ctx context.Context, request runner.Request, runtime sdkRuntime, target sdkBackupDenyAccessTarget) (runner.Result, error) {
	if ctx == nil || runner.ValidateRequest(request) != nil || !runtime.matches(boundary) || !target.valid() {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	environment, err := runner.EnvironmentStrings(request)
	if err != nil || request.Executable != boundary.configuredExecutable || !equalStrings(environment, boundary.environment) {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil || len(data) > 128<<10 {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	if request.StdoutLimitBytes > 128<<10 {
		request.StdoutLimitBytes = 128 << 10
	}
	request.Arguments = []string{"-I", "-S", "-c", sdkBackupDenyAccessProgram, runtime.root, string(data)}
	return runPinnedProcess(ctx, request, runtime.python, boundary.environment)
}

// runSDKControlDeletePermission executes the fixed read-only Storage lock permission program.
func (boundary *processBoundary) runSDKControlDeletePermission(ctx context.Context, request runner.Request, runtime sdkRuntime, target sdkControlDeletePermissionTarget) (runner.Result, error) {
	if ctx == nil || runner.ValidateRequest(request) != nil || !runtime.matches(boundary) || !target.valid() {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	environment, err := runner.EnvironmentStrings(request)
	if err != nil || request.Executable != boundary.configuredExecutable || !equalStrings(environment, boundary.environment) {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil || len(data) > 4096 {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	if request.StdoutLimitBytes > 4096 {
		request.StdoutLimitBytes = 4096
	}
	request.Arguments = []string{"-I", "-S", "-c", sdkControlDeletePermissionProgram, runtime.root, string(data)}
	return runPinnedProcess(ctx, request, runtime.python, boundary.environment)
}

// runSDKReplicationIAM executes only the closed read-only replication permission program.
func (boundary *processBoundary) runSDKReplicationIAM(ctx context.Context, request runner.Request, runtime sdkRuntime, target sdkReplicationIAMTarget) (runner.Result, error) {
	if ctx == nil || runner.ValidateRequest(request) != nil || !runtime.matches(boundary) || !target.valid() {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	environment, err := runner.EnvironmentStrings(request)
	if err != nil || request.Executable != boundary.configuredExecutable || !equalStrings(environment, boundary.environment) {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	request.Arguments = []string{"-I", "-S", "-c", sdkReplicationIAMProgram, runtime.root, string(data)}
	return runPinnedProcess(ctx, request, runtime.python, boundary.environment)
}

// hashBackupObject admits only a generation-specific GCS read. stdout is hashed
// and discarded, never captured. Overflow and diagnostics cancel the process
// group; all failure paths return no digest and never retry the command.
func (boundary *processBoundary) hashBackupObject(ctx context.Context, target backupObjectReadTarget, timeout time.Duration) (backupObjectDigest, error) {
	if boundary == nil || ctx == nil || ctx.Err() != nil || !target.valid() || timeout <= 0 || timeout > storageStepTimeout || !boundary.executableIdentityMatches() {
		return backupObjectDigest{}, errBackupDeny
	}
	runContext, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out := newBackupObjectHasher(target.size, cancel)
	diagnostics := &backupObjectDiagnostics{cancel: cancel}
	command := exec.CommandContext(runContext, boundary.resolvedExecutable, target.arguments()...)
	command.Env = append([]string(nil), boundary.environment...)
	command.Stdin = nil
	command.Stdout = out
	command.Stderr = diagnostics
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	command.WaitDelay = processWaitDelay
	command.Cancel = func() error {
		if command.Process == nil {
			return os.ErrProcessDone
		}
		err := syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	if command.Run() != nil || ctx.Err() != nil || runContext.Err() != nil || diagnostics.seen || !boundary.executableIdentityMatches() {
		return backupObjectDigest{}, errBackupDeny
	}
	return out.result(target.crc32c)
}

// runSDKMonitoringChannels admits only fixed read-only channel inventory.
func (boundary *processBoundary) runSDKMonitoringChannels(ctx context.Context, request runner.Request, runtime sdkRuntime, target monitoringChannelsTarget) (runner.Result, error) {
	if ctx == nil || runner.ValidateRequest(request) != nil || !runtime.matches(boundary) || !target.valid() {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	environment, err := runner.EnvironmentStrings(request)
	if err != nil || request.Executable != boundary.configuredExecutable || !equalStrings(environment, boundary.environment) {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	request.Arguments = []string{"-I", "-S", "-c", sdkMonitoringChannelsProgram, runtime.root, string(data)}
	return runPinnedProcess(ctx, request, runtime.python, boundary.environment)
}

// Original approved router/NAT request, one dispatch with bounded response capture.
func (boundary *processBoundary) insertProvisionedRouter(ctx context.Context, runtime sdkRuntime, target sdkRouterInsertTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !runtime.matches(boundary) || !target.valid() {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	request := runner.Request{Arguments: []string{"-I", "-S", "-c", routerInsertProgram, runtime.root, string(data)}, Timeout: sdkCallTimeout, StdoutLimitBytes: 128 << 10, StderrLimitBytes: 1024}
	result, err := runPinnedProcessCapture(ctx, request, runtime.python, boundary.environment, "router")
	if err != nil || ctx.Err() != nil || result.Stderr.String() != "" {
		return append([]byte(nil), result.Stdout...), errRouterInsert
	}
	return append([]byte(nil), result.Stdout...), nil
}

func (boundary *processBoundary) runSDKRouterPermissions(ctx context.Context, request runner.Request, runtime sdkRuntime, target routerPermissionsTarget) (runner.Result, error) {
	if ctx == nil || runner.ValidateRequest(request) != nil || !runtime.matches(boundary) || !target.valid() {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	environment, err := runner.EnvironmentStrings(request)
	if err != nil || request.Executable != boundary.configuredExecutable || !equalStrings(environment, boundary.environment) {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	request.Arguments = []string{"-I", "-S", "-c", sdkRouterPermissionsProgram, runtime.root, string(data)}
	return runPinnedProcess(ctx, request, runtime.python, boundary.environment)
}

// Original approved address/NAT request, one dispatch with bounded response capture.
func (boundary *processBoundary) insertProvisionedAddress(ctx context.Context, runtime sdkRuntime, target sdkAddressInsertTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !runtime.matches(boundary) || !target.valid() {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	request := runner.Request{Arguments: []string{"-I", "-S", "-c", addressInsertProgram, runtime.root, string(data)}, Timeout: sdkCallTimeout, StdoutLimitBytes: 128 << 10, StderrLimitBytes: 1024}
	result, err := runPinnedProcessCapture(ctx, request, runtime.python, boundary.environment, "address")
	if err != nil || ctx.Err() != nil || result.Stderr.String() != "" {
		return append([]byte(nil), result.Stdout...), errAddressInsert
	}
	return append([]byte(nil), result.Stdout...), nil
}

func (boundary *processBoundary) runSDKAddressPermissions(ctx context.Context, request runner.Request, runtime sdkRuntime, target addressPermissionsTarget) (runner.Result, error) {
	if ctx == nil || runner.ValidateRequest(request) != nil || !runtime.matches(boundary) || !target.valid() {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	environment, err := runner.EnvironmentStrings(request)
	if err != nil || request.Executable != boundary.configuredExecutable || !equalStrings(environment, boundary.environment) {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	request.Arguments = []string{"-I", "-S", "-c", sdkAddressPermissionsProgram, runtime.root, string(data)}
	return runPinnedProcess(ctx, request, runtime.python, boundary.environment)
}

// Single-dispatch IAM create; the local request UUID is journal correlation only.
// IAM create has no idempotency token, so uncertain outcomes are never retried.
func (boundary *processBoundary) insertProvisionedIdentity(ctx context.Context, runtime sdkRuntime, target sdkIdentityInsertTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !runtime.matches(boundary) || !target.valid() {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	request := runner.Request{Arguments: []string{"-I", "-S", "-c", identityInsertProgram, runtime.root, string(data)}, Timeout: sdkCallTimeout, StdoutLimitBytes: 128 << 10, StderrLimitBytes: 1024}
	result, err := runPinnedProcessCapture(ctx, request, runtime.python, boundary.environment, "identity")
	if err != nil || ctx.Err() != nil || result.Stderr.String() != "" {
		return append([]byte(nil), result.Stdout...), errIdentityInsert
	}
	return append([]byte(nil), result.Stdout...), nil
}

func (boundary *processBoundary) insertProvisionedFirewall(ctx context.Context, runtime sdkRuntime, target sdkFirewallInsertTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !runtime.matches(boundary) || !target.valid() {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	request := runner.Request{Arguments: []string{"-I", "-S", "-c", firewallInsertProgram, runtime.root, string(data)}, Timeout: sdkCallTimeout, StdoutLimitBytes: 128 << 10, StderrLimitBytes: 1024}
	result, err := runPinnedProcessCapture(ctx, request, runtime.python, boundary.environment, "firewall")
	if err != nil || ctx.Err() != nil || result.Stderr.String() != "" {
		return append([]byte(nil), result.Stdout...), errFirewallInsert
	}
	return append([]byte(nil), result.Stdout...), nil
}

// backupIAMEffect reports a protected storage mutation that changes IAM
// permission decisions: deny policies, bucket IAM and the tag bindings deny
// conditions read. It also invalidates every reused check that reads IAM
// decisions (attempt50: the home deny policy changed the host access decision
// batch, and the DR step compared a fresh batch with a cached pre-deny one).
func backupIAMEffect(kind string) bool {
	switch kind {
	case "backup-deny", "dr-backup-deny", "backup-iam", "dr-backup-iam", "backup-tag-binding", "dr-backup-tag-binding":
		return true
	}
	return false
}

// Each protected storage mutation dispatches once. Tags, deny policies and
// buckets have no idempotency token; bucket IAM uses the observed policy etag.
func (boundary *processBoundary) insertBackupStorage(ctx context.Context, runtime sdkRuntime, target sdkBackupStorageTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !runtime.matches(boundary) || !target.valid() {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	raw, err := json.Marshal(target)
	if err != nil {
		return nil, errDeploymentBackupStorage
	}
	request := runner.Request{Arguments: []string{"-I", "-S", "-c", backupStorageInsertProgram, runtime.root, string(raw)}, Timeout: sdkCallTimeout, StdoutLimitBytes: 128 << 10, StderrLimitBytes: 1024}
	if backupIAMEffect(target.Kind) {
		noteProviderMutation("iam")
	}
	result, err := runPinnedProcessCapture(ctx, request, runtime.python, boundary.environment, "backup")
	if err != nil || ctx.Err() != nil || result.Stderr.String() != "" {
		return append([]byte(nil), result.Stdout...), errDeploymentBackupStorage
	}
	return append([]byte(nil), result.Stdout...), nil
}

// Each escrow mutation dispatches once. Role and secret creation have no
// idempotency token; the direct grant uses the observed empty-policy etag.
func (boundary *processBoundary) insertEscrow(ctx context.Context, runtime sdkRuntime, target sdkEscrowTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !runtime.matches(boundary) || !target.valid() {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	raw, err := json.Marshal(target)
	if err != nil {
		return nil, errDeploymentEscrow
	}
	request := runner.Request{Arguments: []string{"-I", "-S", "-c", escrowInsertProgram, runtime.root, string(raw)}, Timeout: sdkCallTimeout, StdoutLimitBytes: 128 << 10, StderrLimitBytes: 1024}
	result, err := runPinnedProcessCapture(ctx, request, runtime.python, boundary.environment, "escrow")
	if err != nil || ctx.Err() != nil || result.Stderr.String() != "" {
		return append([]byte(nil), result.Stdout...), errDeploymentEscrow
	}
	return append([]byte(nil), result.Stdout...), nil
}

// Both calls dispatch once. IAM role creation has no idempotency token; the
// binding uses the observed project policy etag and an explicit update mask.
func (boundary *processBoundary) insertHostAccess(ctx context.Context, runtime sdkRuntime, target sdkHostAccessTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !runtime.matches(boundary) || !target.valid() {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	raw, err := json.Marshal(target)
	if err != nil {
		return nil, errHostAccess
	}
	request := runner.Request{Arguments: []string{"-I", "-S", "-c", hostAccessInsertProgram, runtime.root, string(raw)}, Timeout: sdkCallTimeout, StdoutLimitBytes: 128 << 10, StderrLimitBytes: 1024}
	result, err := runPinnedProcessCapture(ctx, request, runtime.python, boundary.environment, "iam")
	if err != nil || ctx.Err() != nil || result.Stderr.String() != "" {
		return append([]byte(nil), result.Stdout...), errHostAccess
	}
	return append([]byte(nil), result.Stdout...), nil
}

func (boundary *processBoundary) insertMonitoring(ctx context.Context, runtime sdkRuntime, target sdkMonitoringInsertTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !runtime.matches(boundary) || !target.valid() {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	raw, err := json.Marshal(target)
	if err != nil {
		return nil, errDeploymentMonitoring
	}
	request := runner.Request{Arguments: []string{"-I", "-S", "-c", monitoringInsertProgram, runtime.root, string(raw)}, Timeout: sdkCallTimeout, StdoutLimitBytes: 128 << 10, StderrLimitBytes: 1024}
	result, err := runPinnedProcessCapture(ctx, request, runtime.python, boundary.environment, "monitoring")
	if err != nil || ctx.Err() != nil || result.Stderr.String() != "" {
		return append([]byte(nil), result.Stdout...), errDeploymentMonitoring
	}
	return append([]byte(nil), result.Stdout...), nil
}

func (boundary *processBoundary) runSDKMonitoringPolicies(ctx context.Context, request runner.Request, runtime sdkRuntime, target monitoringPoliciesTarget) (runner.Result, error) {
	if ctx == nil || runner.ValidateRequest(request) != nil || !runtime.matches(boundary) || !target.valid() {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	request.Arguments = []string{"-I", "-S", "-c", sdkMonitoringPoliciesProgram, runtime.root, string(data)}
	return runPinnedProcess(ctx, request, runtime.python, boundary.environment)
}

func (boundary *processBoundary) runSDKMonitoringPublished(ctx context.Context, request runner.Request, runtime sdkRuntime, target monitoringPublishedTarget) (runner.Result, error) {
	if ctx == nil || runner.ValidateRequest(request) != nil || !runtime.matches(boundary) || !target.valid() {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	request.Arguments = []string{"-I", "-S", "-c", sdkMonitoringPublishedProgram, runtime.root, string(data)}
	return runPinnedProcess(ctx, request, runtime.python, boundary.environment)
}

func (boundary *processBoundary) runSDKGrowthStorage(ctx context.Context, request runner.Request, runtime sdkRuntime, target growthStorageTarget) (runner.Result, error) {
	if ctx == nil || ctx.Err() != nil || runner.ValidateRequest(request) != nil || !runtime.matches(boundary) || !target.valid() {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	request.Arguments = []string{"-I", "-S", "-c", sdkGrowthStorageProgram, runtime.root, string(data)}
	return runPinnedProcess(ctx, request, runtime.python, boundary.environment)
}

func (boundary *processBoundary) runSDKRetentionStorage(ctx context.Context, request runner.Request, runtime sdkRuntime, target retentionStorageTarget) (runner.Result, error) {
	if ctx == nil || ctx.Err() != nil || runner.ValidateRequest(request) != nil || !runtime.matches(boundary) || !target.valid() {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	request.Arguments = []string{"-I", "-S", "-c", sdkRetentionStorageProgram, runtime.root, string(data)}
	return runPinnedProcess(ctx, request, runtime.python, boundary.environment)
}

func (boundary *processBoundary) runSDKDeploymentStatus(ctx context.Context, request runner.Request, runtime sdkRuntime, target statusMetricsTarget) (runner.Result, error) {
	if ctx == nil || ctx.Err() != nil || runner.ValidateRequest(request) != nil || !runtime.matches(boundary) || !target.valid() {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	request.Arguments = []string{"-I", "-S", "-c", sdkDeploymentStatusProgram, runtime.root, string(data)}
	return runPinnedProcess(ctx, request, runtime.python, boundary.environment)
}

func (boundary *processBoundary) runSDKServiceUsage(ctx context.Context, request runner.Request, runtime sdkRuntime, target serviceUsageReadTarget) (runner.Result, error) {
	if ctx == nil || runner.ValidateRequest(request) != nil || !runtime.matches(boundary) || !target.valid() {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	request.Arguments = []string{"-I", "-S", "-c", sdkServiceUsageReadProgram, runtime.root, string(data)}
	return runPinnedProcess(ctx, request, runtime.python, boundary.environment)
}

func (boundary *processBoundary) enableServices(ctx context.Context, runtime sdkRuntime, target serviceUsageEnableTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !runtime.matches(boundary) || !target.valid() {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	raw, err := json.Marshal(target)
	if err != nil {
		return nil, errDeploymentServices
	}
	request := runner.Request{Arguments: []string{"-I", "-S", "-c", serviceUsageEnableProgram, runtime.root, string(raw)}, Timeout: sdkCallTimeout, StdoutLimitBytes: 64 << 10, StderrLimitBytes: 1024}
	result, err := runPinnedProcessCapture(ctx, request, runtime.python, boundary.environment, "services")
	if err != nil || ctx.Err() != nil || result.Stderr.String() != "" {
		return append([]byte(nil), result.Stdout...), errDeploymentServices
	}
	return append([]byte(nil), result.Stdout...), nil
}

func (boundary *processBoundary) runSDKStorageTransferRead(ctx context.Context, request runner.Request, runtime sdkRuntime, target drTransferReadTarget) (runner.Result, error) {
	if ctx == nil || runner.ValidateRequest(request) != nil || !runtime.matches(boundary) || !target.valid() {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	request.Arguments = []string{"-I", "-S", "-c", sdkStorageTransferReadProgram, runtime.root, string(data)}
	return runPinnedProcess(ctx, request, runtime.python, boundary.environment)
}

func (boundary *processBoundary) mutateStorageTransfer(ctx context.Context, runtime sdkRuntime, target drTransferWriteTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !runtime.matches(boundary) || !target.valid() {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	raw, err := json.Marshal(target)
	if err != nil {
		return nil, errDeploymentDRTransfer
	}
	request := runner.Request{Arguments: []string{"-I", "-S", "-c", storageTransferWriteProgram, runtime.root, string(raw)}, Timeout: sdkCallTimeout, StdoutLimitBytes: 64 << 10, StderrLimitBytes: 1024}
	result, err := runPinnedProcessCapture(ctx, request, runtime.python, boundary.environment, "transfer")
	if err != nil || ctx.Err() != nil || result.Stderr.String() != "" {
		return append([]byte(nil), result.Stdout...), errDeploymentDRTransfer
	}
	return append([]byte(nil), result.Stdout...), nil
}

// insertApplicationFirewall reuses the fixed firewall insert program with the
// application rule's own validity; one dispatch, no retries.
func (boundary *processBoundary) insertApplicationFirewall(ctx context.Context, runtime sdkRuntime, target sdkApplicationFirewallTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !runtime.matches(boundary) || !target.valid() {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	request := runner.Request{Arguments: []string{"-I", "-S", "-c", firewallInsertProgram, runtime.root, string(data)}, Timeout: sdkCallTimeout, StdoutLimitBytes: 128 << 10, StderrLimitBytes: 1024}
	result, err := runPinnedProcessCapture(ctx, request, runtime.python, boundary.environment, "firewall")
	if err != nil || ctx.Err() != nil || result.Stderr.String() != "" {
		return append([]byte(nil), result.Stdout...), errApplicationFirewall
	}
	return append([]byte(nil), result.Stdout...), nil
}

// runSDKTeardownRead observes one recorded teardown resource; read-only.
func (boundary *processBoundary) runSDKTeardownRead(ctx context.Context, request runner.Request, runtime sdkRuntime, target teardownTarget) (runner.Result, error) {
	if ctx == nil || runner.ValidateRequest(request) != nil || !runtime.matches(boundary) || !target.validRead() {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	request.Arguments = []string{"-I", "-S", "-c", sdkTeardownReadProgram, runtime.root, string(data)}
	return runPinnedProcess(ctx, request, runtime.python, boundary.environment)
}

// runSDKRestoreStorage executes one read-only restore storage request.
func (boundary *processBoundary) runSDKRestoreStorage(ctx context.Context, request runner.Request, runtime sdkRuntime, target restoreStorageTarget) (runner.Result, error) {
	if ctx == nil || runner.ValidateRequest(request) != nil || !runtime.matches(boundary) || !target.valid() || (target.Kind != "objects" && target.Kind != "object") {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return runner.Result{}, &processFailure{kind: processFailureInvalid}
	}
	request.Arguments = []string{"-I", "-S", "-c", sdkRestoreStorageProgram, runtime.root, string(data)}
	return runPinnedProcess(ctx, request, runtime.python, boundary.environment)
}

// copyRestoreObject dispatches one restore storage mutation: a create-only
// server-side object copy, the plain copy bucket, or its single grant.
func (boundary *processBoundary) copyRestoreObject(ctx context.Context, runtime sdkRuntime, target restoreStorageTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !runtime.matches(boundary) || (target.Kind != "copy" && target.Kind != "bucket" && target.Kind != "grant") || !target.valid() {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	request := runner.Request{Arguments: []string{"-I", "-S", "-c", sdkRestoreStorageProgram, runtime.root, string(data)}, Timeout: sdkCallTimeout, StdoutLimitBytes: 64 << 10, StderrLimitBytes: 1024}
	result, err := runPinnedProcessCapture(ctx, request, runtime.python, boundary.environment, "restore")
	if err != nil || ctx.Err() != nil || result.Stderr.String() != "" {
		return append([]byte(nil), result.Stdout...), errRestoreStorage
	}
	return append([]byte(nil), result.Stdout...), nil
}

// deleteTeardownResource dispatches one preconditioned deletion; no retries.
func (boundary *processBoundary) deleteTeardownResource(ctx context.Context, runtime sdkRuntime, target teardownTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !runtime.matches(boundary) || !target.validDelete() {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	data, err := json.Marshal(target)
	if err != nil {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	request := runner.Request{Arguments: []string{"-I", "-S", "-c", teardownDeleteProgram, runtime.root, string(data)}, Timeout: sdkCallTimeout, StdoutLimitBytes: 128 << 10, StderrLimitBytes: 1024}
	result, err := runPinnedProcessCapture(ctx, request, runtime.python, boundary.environment, "all")
	if err != nil || ctx.Err() != nil || result.Stderr.String() != "" {
		return append([]byte(nil), result.Stdout...), errTeardown
	}
	return append([]byte(nil), result.Stdout...), nil
}

// Persistent SDK read workers. Starting the pinned SDK's Python and importing
// the SDK costs about a second per provider read, far more than most API
// calls, so reads of an enabled SDK run in a few long-lived workers instead:
// the fixed embedded sdk_worker.py program, started from the same pinned
// interpreter, environment and process group rules. A worker runs gcloud
// in-process or one of the fixed embedded SDK programs and returns the same
// stdout, stderr and exit status. Mutations never use a worker.

// sdkWorkerSlots bounds the workers of one SDK: stage reads and ownership
// renewals run concurrently.
const sdkWorkerSlots = 3

// sdkWorkerReplyLimit bounds one reply line (base64 output plus framing).
const sdkWorkerReplyLimit = 64 << 20

type sdkWorkerKey struct{ python, root, environment string }

type sdkWorkerPool struct {
	key         sdkWorkerKey
	environment []string
	mu          sync.Mutex
	disabled    bool
	workers     []*sdkWorker
	changed     chan struct{}
}

type sdkWorker struct {
	mu     sync.Mutex
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader
	next   uint64
	served bool
	dead   bool
	quota  *troubleshooterPipes
}

var sdkWorkerRegistry struct {
	mu      sync.Mutex
	pools   map[sdkWorkerKey]*sdkWorkerPool
	gclouds map[string]sdkWorkerKey
}

func joinedEnvironment(environment []string) string {
	raw, _ := json.Marshal(environment)
	return string(raw)
}

// enableSDKWorkers lets reads through this boundary and its pinned runtime
// use persistent workers.
func enableSDKWorkers(boundary *processBoundary, runtime sdkRuntime) {
	if boundary == nil || runtime.python == "" || runtime.root == "" {
		return
	}
	key := sdkWorkerKey{runtime.python, runtime.root, joinedEnvironment(boundary.environment)}
	r := &sdkWorkerRegistry
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pools == nil {
		r.pools, r.gclouds = map[sdkWorkerKey]*sdkWorkerPool{}, map[string]sdkWorkerKey{}
	}
	if r.pools[key] == nil {
		r.pools[key] = &sdkWorkerPool{key: key, environment: slices.Clone(boundary.environment), changed: make(chan struct{})}
	}
	r.gclouds[boundary.resolvedExecutable+"\x00"+key.environment] = key
}

// routeSDKWorker maps a read to an enabled worker pool: a gcloud command of
// a registered boundary, or a fixed "-I -S -c program root ..." SDK program
// of a registered interpreter and root.
func routeSDKWorker(executable string, environment, arguments []string) (*sdkWorkerPool, map[string]any, bool) {
	r := &sdkWorkerRegistry
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pools == nil {
		return nil, nil, false
	}
	env := joinedEnvironment(environment)
	if key, ok := r.gclouds[executable+"\x00"+env]; ok && r.pools[key] != nil {
		if target, valid := parseSDKLockMediaTarget(arguments); valid {
			data, err := json.Marshal(target)
			if err == nil {
				return r.pools[key], map[string]any{"program": sdkLockMediaProgram, "argv": []string{key.root, string(data)}}, true
			}
		}
	}
	// gcloud storage object data commands stream bytes and may start their
	// own transfer processes; except for the bounded lock SDK read above,
	// they always run as processes. Only the fixed
	// metadata reads below, which return one bounded JSON document, may use a
	// worker.
	if key, ok := r.gclouds[executable+"\x00"+env]; ok && r.pools[key] != nil && (len(arguments) == 0 || arguments[0] != "storage" || storageMetadataRead(arguments)) {
		return r.pools[key], map[string]any{"cli": slices.Clone(arguments)}, true
	}
	if len(arguments) >= 5 && arguments[0] == "-I" && arguments[1] == "-S" && arguments[2] == "-c" {
		if pool := r.pools[sdkWorkerKey{executable, arguments[4], env}]; pool != nil {
			return pool, map[string]any{"program": arguments[3], "argv": slices.Clone(arguments[4:])}, true
		}
	}
	return nil, nil, false
}

// storageMetadataRead reports a gcloud storage bucket or object metadata read.
func storageMetadataRead(arguments []string) bool {
	if len(arguments) < 3 || arguments[0] != "storage" {
		return false
	}
	switch arguments[1] + " " + arguments[2] {
	case "buckets describe", "buckets get-iam-policy", "buckets list", "objects describe", "objects list":
		return true
	}
	return false
}

// acquire returns a locked live worker, starting one when a slot is free.
// A worker that cannot start disables the pool; reads then use processes.
func (pool *sdkWorkerPool) acquire(ctx context.Context) *sdkWorker {
	for {
		pool.mu.Lock()
		if pool.disabled || ctx.Err() != nil {
			pool.mu.Unlock()
			return nil
		}
		// Take the first idle live worker; remove idle dead ones. Busy workers
		// stay listed until their owner releases them and signals the pool.
		var live []*sdkWorker
		var idle *sdkWorker
		for _, w := range pool.workers {
			if idle == nil && w.mu.TryLock() {
				if w.dead {
					w.mu.Unlock()
					continue
				}
				idle = w
			}
			live = append(live, w)
		}
		pool.workers = live
		if idle != nil {
			pool.mu.Unlock()
			return idle
		}
		if len(live) < sdkWorkerSlots {
			w, err := startSDKWorker(pool.key, pool.environment)
			if err != nil {
				pool.disabled = true
				pool.notifyLocked()
				pool.mu.Unlock()
				return nil
			}
			w.mu.Lock()
			pool.workers = append(pool.workers, w)
			pool.mu.Unlock()
			return w
		}
		changed := pool.changed
		pool.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil
		case <-changed:
		}
	}
}

// notifyLocked wakes queued readers after a worker is released or the pool
// is disabled. The channel is captured under the same mutex as availability.
func (pool *sdkWorkerPool) notifyLocked() {
	close(pool.changed)
	pool.changed = make(chan struct{})
}

func (pool *sdkWorkerPool) release(w *sdkWorker) {
	w.mu.Unlock()
	pool.mu.Lock()
	pool.notifyLocked()
	pool.mu.Unlock()
}

func startSDKWorker(key sdkWorkerKey, environment []string) (*sdkWorker, error) {
	command := exec.Command(key.python, "-I", "-S", "-c", sdkWorkerProgram, key.root)
	command.Env = slices.Clone(environment)
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	command.Stderr = nil
	pipes, err := newTroubleshooterPipes(context.Background(), sharedTroubleshooterPacer)
	if err != nil {
		return nil, err
	}
	started := false
	defer func() {
		if !started {
			pipes.close()
		}
	}()
	command.ExtraFiles = pipes.childFiles()
	stdin, err := command.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := command.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := command.Start(); err != nil {
		return nil, err
	}
	started = true
	pipes.closeChildFiles()
	return &sdkWorker{cmd: command, stdin: stdin, stdout: bufio.NewReaderSize(stdout, 1<<20), quota: pipes}, nil
}

// kill ends the worker's process group; the caller holds w.mu.
func (w *sdkWorker) kill() {
	w.dead = true
	if w.quota != nil {
		w.quota.close()
	}
	if w.cmd.Process != nil {
		_ = syscall.Kill(-w.cmd.Process.Pid, syscall.SIGKILL)
	}
	_ = w.stdin.Close()
	go func() { _ = w.cmd.Wait() }()
}

type sdkWorkerReply struct {
	ID     uint64 `json:"id"`
	Stdout []byte `json:"stdout"`
	Stderr []byte `json:"stderr"`
	Code   int    `json:"code"`
}

// run serves one read. served is false when the worker could not answer at
// all (it could not start or broke its protocol); the read then runs as a
// process. A timeout or cancellation is the read's own outcome, as for a
// process: the worker is killed and the failure returned.
func (pool *sdkWorkerPool) run(ctx context.Context, request runner.Request, payload map[string]any) (result runner.Result, err error, served bool) {
	if ctx == nil || ctx.Err() != nil {
		return result, nil, false
	}
	runContext, cancel := context.WithTimeout(ctx, request.Timeout)
	defer cancel()
	startedAt := time.Now().UTC()
	w := pool.acquire(runContext)
	if runContext.Err() != nil {
		if w != nil {
			pool.release(w)
		}
		kind := processFailureTimeout
		if errors.Is(runContext.Err(), context.Canceled) {
			kind = processFailureCanceled
		}
		return runner.Result{StartedAt: startedAt, EndedAt: time.Now().UTC(), ExitCode: -1, Stderr: redact.Sanitize("")}, &processFailure{kind: kind}, true
	}
	if w == nil {
		return result, nil, false
	}
	defer pool.release(w)
	w.next++
	payload["id"] = w.next
	line, encodeErr := json.Marshal(payload)
	if encodeErr != nil {
		return result, nil, false
	}
	type exchange struct {
		reply sdkWorkerReply
		err   error
	}
	done := make(chan exchange, 1)
	go func() {
		if _, err := w.stdin.Write(append(line, '\n')); err != nil {
			done <- exchange{err: err}
			return
		}
		var raw []byte
		for {
			chunk, err := w.stdout.ReadSlice('\n')
			raw = append(raw, chunk...)
			if len(raw) > sdkWorkerReplyLimit {
				done <- exchange{err: errors.New("sdk worker reply limit")}
				return
			}
			if err == nil {
				break
			}
			if !errors.Is(err, bufio.ErrBufferFull) {
				done <- exchange{err: err}
				return
			}
		}
		var reply sdkWorkerReply
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		done <- exchange{reply: reply, err: decoder.Decode(&reply)}
	}()
	var got exchange
	select {
	case got = <-done:
	case <-runContext.Done():
		w.kill()
		<-done
		kind := processFailureTimeout
		if ctx.Err() != nil && !errors.Is(ctx.Err(), context.DeadlineExceeded) {
			kind = processFailureCanceled
		}
		return runner.Result{StartedAt: startedAt, EndedAt: time.Now().UTC(), ExitCode: -1, Stderr: redact.Sanitize("")}, &processFailure{kind: kind}, true
	}
	endedAt := time.Now().UTC()
	if got.err != nil || got.reply.ID != w.next {
		// A broken worker never serves again; this read runs as a process.
		w.kill()
		pool.mu.Lock()
		pool.disabled = pool.disabled || !w.served
		pool.notifyLocked()
		pool.mu.Unlock()
		return result, nil, false
	}
	w.served = true
	stdout := newBoundedCapture(request.StdoutLimitBytes)
	stderr := newBoundedCapture(request.StderrLimitBytes)
	_, _ = stdout.Write(got.reply.Stdout)
	_, _ = stderr.Write(got.reply.Stderr)
	diagnostics := redact.Sanitize("")
	if !stderr.exceeded {
		diagnostics = redact.Sanitize(string(stderr.bytes()))
	}
	result = runner.Result{ExitCode: got.reply.Code, Stdout: append([]byte(nil), stdout.bytes()...), StdoutSHA256: stdout.digest(), Stderr: diagnostics, StderrSHA256: stderr.digest(), StartedAt: startedAt, EndedAt: endedAt}
	if stdout.exceeded {
		return failureResult(result), &processFailure{kind: processFailureStdoutLimit}, true
	}
	if stderr.exceeded {
		return failureResult(result), &processFailure{kind: processFailureStderrLimit}, true
	}
	if got.reply.Code != 0 {
		return failureResult(result), &processFailure{kind: processFailureExit, exitCode: got.reply.Code}, true
	}
	return result, nil, true
}

// closeSDKWorkers ends every worker and forgets every enabled SDK (tests).
func closeSDKWorkers() {
	r := &sdkWorkerRegistry
	r.mu.Lock()
	pools := r.pools
	r.pools, r.gclouds = nil, nil
	r.mu.Unlock()
	for _, pool := range pools {
		pool.mu.Lock()
		pool.disabled = true
		pool.notifyLocked()
		workers := slices.Clone(pool.workers)
		pool.mu.Unlock()
		// A serving worker holds its own lock and may then take pool.mu.
		for _, w := range workers {
			w.mu.Lock()
			if !w.dead {
				w.kill()
			}
			w.mu.Unlock()
		}
	}
}

// troubleshooterPipes is a private request/permit channel shared with a child.
// Pipe setup stays in the sealed process boundary; no filesystem paths or
// listening sockets are introduced. close cancels queued permits and joins
// the service goroutine, including when the child never finishes a line.
type troubleshooterPipes struct {
	requests, requestWriter, grants, grantReader *os.File
	cancel                                       context.CancelFunc
	done                                         chan struct{}
}

func newTroubleshooterPipes(parent context.Context, pacer *troubleshooterPacer) (*troubleshooterPipes, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	g, gr, err := os.Pipe()
	if err != nil {
		_ = r.Close()
		_ = w.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	p := &troubleshooterPipes{requests: r, requestWriter: w, grants: gr, grantReader: g, cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(p.done)
		defer func() { _ = p.grants.Close() }()
		reader := bufio.NewReaderSize(p.requests, 256)
		for {
			line, err := reader.ReadSlice('\n')
			if err != nil || len(line) > 256 {
				return
			}
			var project string
			if json.Unmarshal(line, &project) != nil || project == "" || len(project) > 128 {
				return
			}
			if pacer.wait(ctx, project) != nil {
				return
			}
			if _, err := p.grants.Write([]byte{'G'}); err != nil {
				return
			}
		}
	}()
	return p, nil
}

func (p *troubleshooterPipes) childFiles() []*os.File {
	return []*os.File{p.requestWriter, p.grantReader}
}

func (p *troubleshooterPipes) closeChildFiles() {
	_ = p.requestWriter.Close()
	_ = p.grantReader.Close()
}

func (p *troubleshooterPipes) close() {
	p.cancel()
	_ = p.requests.Close()
	_ = p.grants.Close()
	p.closeChildFiles()
	<-p.done
}
