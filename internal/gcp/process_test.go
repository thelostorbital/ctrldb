// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

func TestProcessBoundaryRunsWithoutShellOrAmbientEnvironment(t *testing.T) {
	executable := helperExecutable(t)
	boundary := mustProcessBoundary(t, executable)

	ambientName := "CTRLDB_SYNTHETIC_AMBIENT_VALUE"
	t.Setenv(ambientName, "must-not-leak")
	marker := filepath.Join(t.TempDir(), "shell-side-effect")
	argument := "$(touch " + marker + "); still-one-argument"
	request := validProcessRequest(executable)
	request.Arguments = helperArguments("inspect", ambientName, argument)

	result, err := boundary.Run(context.Background(), request)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if got, want := string(result.Stdout), "ambient=\nargument="+argument; got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("shell-shaped argument caused a side effect: %v", err)
	}
	if result.ExitCode != 0 || !result.StartedAt.Before(result.EndedAt) {
		t.Fatalf("result metadata = %#v", result)
	}
}

func TestProcessBoundarySanitizesDiagnosticsAndHashesStreams(t *testing.T) {
	t.Parallel()

	executable := helperExecutable(t)
	boundary := mustProcessBoundary(t, executable)
	request := validProcessRequest(executable)
	request.Arguments = helperArguments("success-with-diagnostics")

	result, err := boundary.Run(context.Background(), request)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if got, want := string(result.Stdout), `{"status":"ok"}`; got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
	if got := result.Stderr.String(); got != "token=[redacted]" || strings.Contains(got, "SYNTHETIC") {
		t.Fatalf("sanitized stderr = %q", got)
	}
	if got, want := result.StdoutSHA256, digest(`{"status":"ok"}`); got != want {
		t.Fatalf("stdout digest = %q, want %q", got, want)
	}
	if got, want := result.StderrSHA256, digest("token=SYNTHETIC_PROCESS_TOKEN"); got != want {
		t.Fatalf("stderr digest = %q, want %q", got, want)
	}
}

func TestProcessBoundaryRejectsInvalidConstruction(t *testing.T) {
	t.Parallel()

	executable := helperExecutable(t)
	environment := validProcessEnvironment()
	nonExecutable := filepath.Join(t.TempDir(), "gcloud")
	if err := os.WriteFile(nonExecutable, []byte("fixture"), 0o600); err != nil {
		t.Fatalf("write non-executable fixture: %v", err)
	}
	launcherLink := filepath.Join(t.TempDir(), "gcloud")
	if err := os.Symlink("/bin/sh", launcherLink); err != nil {
		t.Fatalf("create forbidden launcher link: %v", err)
	}

	tests := []struct {
		name        string
		executable  string
		environment []runner.EnvironmentVariable
	}{
		{name: "empty executable", executable: "", environment: environment},
		{name: "relative executable", executable: "bin/gcloud", environment: environment},
		{name: "unclean executable", executable: filepath.Dir(executable) + "/../" + filepath.Base(filepath.Dir(executable)) + "/gcloud", environment: environment},
		{name: "wrong executable", executable: os.Args[0], environment: environment},
		{name: "missing executable", executable: filepath.Join(t.TempDir(), "gcloud"), environment: environment},
		{name: "directory", executable: filepath.Join(t.TempDir(), "gcloud"), environment: environment},
		{name: "non executable", executable: nonExecutable, environment: environment},
		{name: "symlink to shell", executable: launcherLink, environment: environment},
		{name: "invalid environment", executable: executable, environment: environment[:len(environment)-1]},
	}
	if err := os.Mkdir(tests[5].executable, 0o700); err != nil {
		t.Fatalf("create directory fixture: %v", err)
	}

	// A malformed path or environment is refused at construction. A missing or
	// invalid installation is not needed until gcloud runs (only the IAP
	// tunnel), so it leaves the boundary unpinned and every start fails closed.
	unpinned := map[string]bool{"missing executable": true, "directory": true, "non executable": true, "symlink to shell": true}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			boundary, err := newProcessBoundary(test.executable, test.environment)
			if !unpinned[test.name] {
				assertProcessFailure(t, err, processFailureInvalid)
				return
			}
			if err != nil || boundary.executableIdentityMatches() {
				t.Fatalf("unpinned boundary = %v, %v", boundary, err)
			}
			request := validProcessRequest(test.executable)
			_, err = boundary.Run(context.Background(), request)
			assertProcessFailure(t, err, processFailureInvalid)
			target := iapTarget{"operator@example.invalid", "example-project", "us-central1-a", "ctrldb-test-echo"}
			if s, err := boundary.startIAP(context.Background(), target, time.Now().UTC().Add(time.Minute)); err == nil || s != nil {
				t.Fatal("tunnel started through an unpinned boundary")
			}
		})
	}
}

func TestProcessBoundaryRejectsRequestDrift(t *testing.T) {
	t.Parallel()

	executable := helperExecutable(t)
	boundary := mustProcessBoundary(t, executable)
	tests := []struct {
		name   string
		mutate func(*runner.Request)
	}{
		{name: "different executable", mutate: func(request *runner.Request) { request.Executable = filepath.Join(t.TempDir(), "gcloud") }},
		{name: "different environment", mutate: func(request *runner.Request) { request.Environment[0].Value = "/different" }},
		{name: "zero timeout", mutate: func(request *runner.Request) { request.Timeout = 0 }},
		{name: "excess timeout", mutate: func(request *runner.Request) { request.Timeout = runner.MaxTimeout + time.Nanosecond }},
		{name: "zero stdout limit", mutate: func(request *runner.Request) { request.StdoutLimitBytes = 0 }},
		{name: "excess stderr limit", mutate: func(request *runner.Request) { request.StderrLimitBytes = runner.MaxStderrBytes + 1 }},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			request := validProcessRequest(executable)
			test.mutate(&request)
			_, err := boundary.Run(context.Background(), request)
			assertProcessFailure(t, err, processFailureInvalid)
		})
	}

	request := validProcessRequest(executable)
	var missingContext context.Context
	_, err := boundary.Run(missingContext, request)
	assertProcessFailure(t, err, processFailureInvalid)
}

func TestProcessBoundaryRejectsExecutableReplacementBeforeRun(t *testing.T) {
	t.Parallel()

	executable := helperExecutable(t)
	boundary := mustProcessBoundary(t, executable)
	replacement := filepath.Join(filepath.Dir(executable), "replacement")
	if err := os.WriteFile(replacement, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatalf("write replacement executable: %v", err)
	}
	if err := os.Rename(replacement, executable); err != nil {
		t.Fatalf("replace executable: %v", err)
	}

	_, err := boundary.Run(context.Background(), validProcessRequest(executable))
	assertProcessFailure(t, err, processFailureInvalid)
}

func TestProcessBoundaryClassifiesCancellationAndTimeout(t *testing.T) {
	// Process launch can be delayed substantially by parallel provider fixtures.
	// Keep this timing assertion serial and well below the helper's five-second sleep.

	executable := helperExecutable(t)
	boundary := mustProcessBoundary(t, executable)

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	request := validProcessRequest(executable)
	request.Arguments = helperArguments("sleep")
	result, err := boundary.Run(canceled, request)
	assertProcessFailure(t, err, processFailureCanceled)
	assertFailureResultHasNoStdout(t, result)

	request = validProcessRequest(executable)
	request.Arguments = helperArguments("sleep")
	request.Timeout = 500 * time.Millisecond
	result, err = boundary.Run(context.Background(), request)
	assertProcessFailure(t, err, processFailureTimeout)
	assertFailureResultHasNoStdout(t, result)

	request = validProcessRequest(executable)
	request.Arguments = helperArguments("overflow-stderr-sleep")
	request.Timeout = 500 * time.Millisecond
	request.StderrLimitBytes = 32
	result, err = boundary.Run(context.Background(), request)
	assertProcessFailure(t, err, processFailureTimeout)
	assertFailureResultHasNoStdout(t, result)
	if result.Stderr.String() != "" {
		t.Fatalf("timeout overflow stderr = %q, want discarded diagnostics", result.Stderr.String())
	}

	deadline, stop := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer stop()
	request = validProcessRequest(executable)
	request.Arguments = helperArguments("sleep")
	result, err = boundary.Run(deadline, request)
	assertProcessFailure(t, err, processFailureTimeout)
	assertFailureResultHasNoStdout(t, result)
}

func TestProcessContextFailureDoesNotRewriteSuccessfulCompletion(t *testing.T) {
	t.Parallel()

	if got := processContextFailure(nil, context.DeadlineExceeded, context.DeadlineExceeded); got != 0 {
		t.Fatalf("successful completion classified as failure kind %d", got)
	}
	processErr := errors.New("synthetic process failure")
	if got := processContextFailure(processErr, context.DeadlineExceeded, context.DeadlineExceeded); got != processFailureTimeout {
		t.Fatalf("deadline failure kind = %d, want %d", got, processFailureTimeout)
	}
	if got := processContextFailure(processErr, context.Canceled, context.Canceled); got != processFailureCanceled {
		t.Fatalf("cancellation failure kind = %d, want %d", got, processFailureCanceled)
	}
}

func TestProcessBoundaryClassifiesExitAndRedactsFailureOutput(t *testing.T) {
	t.Parallel()

	executable := helperExecutable(t)
	boundary := mustProcessBoundary(t, executable)
	request := validProcessRequest(executable)
	request.Arguments = helperArguments("fail")

	result, err := boundary.Run(context.Background(), request)
	assertProcessFailure(t, err, processFailureExit)
	assertFailureResultHasNoStdout(t, result)
	if result.ExitCode != 23 {
		t.Fatalf("exit code = %d, want 23", result.ExitCode)
	}
	if got := result.Stderr.String(); got != "password=[redacted]" || strings.Contains(got, "SYNTHETIC") {
		t.Fatalf("sanitized stderr = %q", got)
	}
	if strings.Contains(err.Error(), "SYNTHETIC") || strings.Contains(err.Error(), "password") {
		t.Fatalf("error leaked process output: %q", err)
	}
}

func TestProcessBoundaryClassifiesOutputLimits(t *testing.T) {
	t.Parallel()

	executable := helperExecutable(t)
	boundary := mustProcessBoundary(t, executable)
	tests := []struct {
		name string
		mode string
		kind processFailureKind
	}{
		{name: "stdout", mode: "overflow-stdout", kind: processFailureStdoutLimit},
		{name: "stderr", mode: "overflow-stderr", kind: processFailureStderrLimit},
		{name: "both", mode: "overflow-both", kind: processFailureStdoutLimit},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			request := validProcessRequest(executable)
			request.Arguments = helperArguments(test.mode)
			request.StdoutLimitBytes = 32
			request.StderrLimitBytes = 32
			result, err := boundary.Run(context.Background(), request)
			assertProcessFailure(t, err, test.kind)
			assertFailureResultHasNoStdout(t, result)
			if strings.Contains(err.Error(), "SYNTHETIC") {
				t.Fatalf("error leaked output: %q", err)
			}
			if (test.kind == processFailureStderrLimit || test.mode == "overflow-both") && result.Stderr.String() != "" {
				t.Fatalf("overflow stderr = %q, want discarded diagnostics", result.Stderr.String())
			}
		})
	}
}

func TestProcessHelper(t *testing.T) {
	separator := -1
	for index, argument := range os.Args {
		if argument == "--" {
			separator = index
			break
		}
	}
	if separator < 0 || separator+1 >= len(os.Args) {
		return
	}

	arguments := os.Args[separator+1:]
	switch arguments[0] {
	case "inspect":
		writeHelper(os.Stdout, "ambient="+os.Getenv(arguments[1])+"\nargument="+arguments[2])
	case "success-with-diagnostics":
		writeHelper(os.Stdout, `{"status":"ok"}`)
		writeHelper(os.Stderr, "token=SYNTHETIC_PROCESS_TOKEN")
	case "sleep":
		time.Sleep(5 * time.Second)
	case "fail":
		writeHelper(os.Stdout, "token=SYNTHETIC_STDOUT_TOKEN")
		writeHelper(os.Stderr, "password=SYNTHETIC_PROCESS_PASSWORD")
		os.Exit(23)
	case "overflow-stdout":
		writeHelper(os.Stdout, strings.Repeat("SYNTHETIC-STDOUT-", 16))
	case "overflow-stderr":
		writeHelper(os.Stderr, overflowSecretDiagnostic())
	case "overflow-both":
		writeHelper(os.Stdout, strings.Repeat("SYNTHETIC-STDOUT-", 16))
		writeHelper(os.Stderr, overflowSecretDiagnostic())
	case "overflow-stderr-sleep":
		writeHelper(os.Stderr, overflowSecretDiagnostic())
		time.Sleep(5 * time.Second)
	default:
		os.Exit(24)
	}
	os.Exit(0)
}

func writeHelper(destination io.Writer, value string) {
	if _, err := io.WriteString(destination, value); err != nil {
		os.Exit(25)
	}
}

func overflowSecretDiagnostic() string {
	return strings.Join([]string{"-----BEGIN PRIVATE", "KEY-----\n"}, " ") +
		strings.Repeat("SYNTHETIC-SECRET-", 16)
}

func helperExecutable(t *testing.T) string {
	t.Helper()
	current, err := os.Executable()
	if err != nil {
		t.Fatalf("resolve test executable: %v", err)
	}
	executable := filepath.Join(t.TempDir(), "gcloud")
	if err := os.Link(current, executable); err != nil {
		t.Fatalf("create gcloud test executable: %v", err)
	}
	return executable
}

func mustProcessBoundary(t *testing.T, executable string) *processBoundary {
	t.Helper()
	boundary, err := newProcessBoundary(executable, validProcessEnvironment())
	if err != nil {
		t.Fatalf("newProcessBoundary() error = %v", err)
	}
	return boundary
}

func validProcessRequest(executable string) runner.Request {
	return runner.Request{
		Executable:       executable,
		Arguments:        helperArguments("success-with-diagnostics"),
		Environment:      validProcessEnvironment(),
		Timeout:          5 * time.Second,
		StdoutLimitBytes: 1024,
		StderrLimitBytes: 1024,
	}
}

func validProcessEnvironment() []runner.EnvironmentVariable {
	return []runner.EnvironmentVariable{
		{Name: "PATH", Value: "/usr/bin:/bin"},
		{Name: "HOME", Value: "/tmp/ctrldb-synthetic-home"},
		{Name: "CLOUDSDK_CONFIG", Value: "/tmp/ctrldb-synthetic-config"},
		{Name: "CLOUDSDK_CORE_DISABLE_PROMPTS", Value: "1"},
		{Name: "CLOUDSDK_CORE_DISABLE_USAGE_REPORTING", Value: "1"},
		{Name: "NO_COLOR", Value: "1"},
		{Name: "LANG", Value: "C.UTF-8"},
	}
}

func helperArguments(mode string, arguments ...string) []string {
	result := []string{"-test.run=^TestProcessHelper$", "--", mode}
	return append(result, arguments...)
}

func assertProcessFailure(t *testing.T, err error, want processFailureKind) {
	t.Helper()
	var failure *processFailure
	if !errors.As(err, &failure) || failure.kind != want {
		t.Fatalf("error = %#v, want process failure kind %d", err, want)
	}
}

func assertFailureResultHasNoStdout(t *testing.T, result runner.Result) {
	t.Helper()
	if result.Stdout != nil {
		t.Fatalf("failure stdout = %q, want nil", result.Stdout)
	}
}

func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
