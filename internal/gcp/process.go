// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

// Package gcp contains typed Google Cloud adapters. Process creation is sealed
// in this file; callers outside this package receive provider operations rather
// than an argv execution capability.
package gcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hosttransport"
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
	variables            []runner.EnvironmentVariable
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
	environmentStrings, err := runner.EnvironmentStrings(validationRequest)
	if err != nil {
		return nil, &processFailure{kind: processFailureInvalid}
	}
	boundary := &processBoundary{
		configuredExecutable: executable,
		environment:          append([]string(nil), environmentStrings...),
		variables:            append([]runner.EnvironmentVariable(nil), environment...),
	}

	// Only the IAP tunnel runs gcloud. A missing or invalid installation does
	// not stop commands that never open a tunnel: the boundary stays unpinned
	// and every process start through it fails closed.
	resolved, err := filepath.EvalSymlinks(executable)
	if err != nil || !filepath.IsAbs(resolved) || filepath.Clean(resolved) != resolved {
		return boundary, nil
	}
	resolvedRequest := validationRequest
	resolvedRequest.Executable = resolved
	if err := runner.ValidateRequest(resolvedRequest); err != nil || filepath.Base(resolved) != "gcloud" {
		return boundary, nil
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return boundary, nil
	}
	boundary.resolvedExecutable, boundary.executableInfo = resolved, info
	return boundary, nil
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

// providerLatency is added before every provider process and, by the
// composite test fake, before every official-client request. It is zero in
// production; latency tests set it to reproduce measured live round trips.
// It is atomic because a failed test's cleanup may restore it while
// requests it started are still in flight.
var providerLatencyNanos atomic.Int64

func providerLatency() time.Duration { return time.Duration(providerLatencyNanos.Load()) }

// providerLatencyApplied marks a context whose provider call a test fake has
// already delayed, so a fake that answers through a fixture process does not
// delay the same call twice. Production never sets it.
type providerLatencyApplied struct{}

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
	if latency := providerLatency(); latency > 0 && ctx.Value(providerLatencyApplied{}) == nil {
		select {
		case <-ctx.Done():
		case <-time.After(latency):
		}
	}
	runContext, cancel := context.WithTimeout(ctx, request.Timeout)
	defer cancel()

	stdout := newBoundedCapture(request.StdoutLimitBytes)
	stderr := newBoundedCapture(request.StderrLimitBytes)

	command := exec.CommandContext(runContext, executable, request.Arguments...)
	command.Env = append([]string(nil), environment...)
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
	if boundary.executableInfo == nil || boundary.resolvedExecutable == "" {
		return false
	}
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

// startIAP opens only a port-22 stdio tunnel. It cannot invoke compute ssh,
// modify metadata, import keys, select another port, or run a remote command.
// No public adapter exposes this until provider custody/permission admission is
// connected. Pipe deadlines support the native pinned SSH layer above it.
// Each start first runs the local `gcloud info` pin check (pinTunnelSDK).
func (boundary *processBoundary) startIAP(parent context.Context, target iapTarget, expires time.Time) (*iapStream, error) {
	now := time.Now()
	if boundary == nil || parent == nil || parent.Err() != nil || !target.valid() || expires.Location() != time.UTC || !now.Before(expires) || expires.Sub(now) > hosttransport.MaxConnectionLifetime || !boundary.executableIdentityMatches() {
		return nil, errIAPStream
	}
	// The tunnel is the only gcloud command CtrlDB runs: pin and version-check
	// the installation here, immediately before it starts.
	if boundary.pinTunnelSDK(parent) != nil || parent.Err() != nil || !time.Now().Before(expires) {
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
	diagnostics := &iapDiagnostics{remaining: 64 << 10, cancel: cancel}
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
		ended := ctx.Err() != nil
		if result != nil || ended {
			stream.err = errIAPStream
		}
		stream.exit = iapExitSummary(!ended, command.ProcessState, 64<<10-diagnostics.remaining, time.Now().UTC())
		stop()
		cancel()
		_ = inWrite.Close()
		close(stream.done)
	}()
	return stream, nil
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
