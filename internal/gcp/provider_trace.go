// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

// providerTrace is an operator-enabled forensic record of provider calls: one
// JSON line per call with its command shape, transport path, timing,
// exit status, failure kind and redacted diagnostics. It never grants
// authority or changes a call's outcome, and a trace write failure is ignored.
// Output bytes are kept only for compute CLI reads and the subnet permission
// program, which return resource metadata or IAM decisions; every other call
// keeps only the output digest and length. The account is replaced everywhere.
var providerTrace struct {
	mu   sync.Mutex
	path string
	file *os.File
}

// EnableProviderTrace starts appending provider call records to path, so the
// separate plan, cost, approval and apply invocations share one file. The file
// is created with mode 0600 when absent; an existing one must be a private
// regular file, never a symlink. Enabling the same path again is a no-op. It is
// off unless the operator asks for it.
func EnableProviderTrace(path string) error {
	if path == "" {
		return errors.New("provider trace path is empty")
	}
	providerTrace.mu.Lock()
	defer providerTrace.mu.Unlock()
	if providerTrace.file != nil {
		if providerTrace.path == path {
			return nil
		}
		return errors.New("provider trace already enabled")
	}
	before, err := os.Lstat(path)
	flags := os.O_RDWR | os.O_APPEND
	if errors.Is(err, os.ErrNotExist) {
		before = nil
		flags |= os.O_CREATE | os.O_EXCL
	} else if err != nil || !privateProviderTraceFile(before) {
		return errors.New("provider trace must be a private regular file")
	}
	// Exclusive creation cannot follow a substituted final symlink. For an
	// existing file, no bytes are written until the descriptor and both path
	// observations identify the same private regular file.
	file, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return err
	}
	opened, statErr := file.Stat()
	current, pathErr := os.Lstat(path)
	if statErr != nil || pathErr != nil || !providerTraceFileMatches(before, opened, current) {
		_ = file.Close()
		return errors.New("provider trace must be a private regular file")
	}
	providerTrace.path, providerTrace.file = path, file
	return nil
}

func privateProviderTraceFile(info os.FileInfo) bool {
	return info != nil && info.Mode().IsRegular() && info.Mode().Perm() == 0o600
}

func providerTraceFileMatches(before, opened, current os.FileInfo) bool {
	return privateProviderTraceFile(opened) && privateProviderTraceFile(current) &&
		os.SameFile(opened, current) && (before == nil || (privateProviderTraceFile(before) && os.SameFile(before, opened)))
}

func providerTraceEnabled() bool {
	providerTrace.mu.Lock()
	defer providerTrace.mu.Unlock()
	return providerTrace.file != nil
}

type providerTraceRecord struct {
	StartedAt    time.Time `json:"startedAt"`
	Milliseconds int64     `json:"ms"`
	Path         string    `json:"path"`
	Mutation     string    `json:"mutation,omitempty"`
	Command      []string  `json:"command"`
	ExitCode     int       `json:"exitCode"`
	Failure      string    `json:"failure,omitempty"`
	StdoutSHA256 string    `json:"stdoutSHA256"`
	StdoutBytes  int       `json:"stdoutBytes"`
	Stdout       string    `json:"stdout,omitempty"`
	Stderr       string    `json:"stderr,omitempty"`
}

var providerTraceFailures = map[processFailureKind]string{
	processFailureInvalid: "invalid", processFailureStart: "start", processFailureExit: "exit",
	processFailureTimeout: "timeout", processFailureCanceled: "canceled",
	processFailureStdoutLimit: "stdout-limit", processFailureStderrLimit: "stderr-limit",
}

// traceProvider appends one logical transport record. Native adapters retain
// command identity as forensic metadata; it is never dispatched as argv.
func traceProvider(arguments []string, mutation, path string, startedAt time.Time, result runner.Result, err error) {
	account, command, keepStdout := providerTraceCommand(arguments)
	scrub := func(text string) string {
		if account != "" {
			text = strings.ReplaceAll(text, account, "<account>")
		}
		return text
	}
	sum := sha256.Sum256(result.Stdout)
	record := providerTraceRecord{StartedAt: startedAt.UTC(), Milliseconds: time.Since(startedAt).Milliseconds(), Path: path, Mutation: mutation,
		Command: command, ExitCode: result.ExitCode, StdoutSHA256: hex.EncodeToString(sum[:]), StdoutBytes: len(result.Stdout)}
	var failure *processFailure
	var readFailure *ReadError
	if errors.As(err, &failure) {
		record.Failure = providerTraceFailures[failure.kind]
	} else if errors.Is(err, context.Canceled) {
		record.Failure = "canceled"
	} else if errors.Is(err, context.DeadlineExceeded) {
		record.Failure = "timeout"
	} else if errors.As(err, &readFailure) {
		record.Failure = string(readFailure.Kind())
	} else if err != nil {
		record.Failure = "other"
	}
	if keepStdout && len(result.Stdout) <= 256<<10 {
		record.Stdout = scrub(string(result.Stdout))
	}
	if stderr := result.Stderr.String(); stderr != "" {
		if len(stderr) > 2048 {
			stderr = stderr[:2048]
		}
		record.Stderr = scrub(stderr)
	}
	for i := range record.Command {
		record.Command[i] = scrub(record.Command[i])
	}
	line, marshalErr := json.Marshal(record)
	if marshalErr != nil {
		return
	}
	providerTrace.mu.Lock()
	defer providerTrace.mu.Unlock()
	if providerTrace.file != nil {
		_, _ = providerTrace.file.Write(append(line, '\n'))
	}
}

// providerTraceCommand returns the account to scrub, the recorded command and
// whether its output may be kept. An embedded SDK program and its arguments
// are named by digest, never copied, except the subnet permission program's
// target (account, project, region, subnet name, network ID).
func providerTraceCommand(arguments []string) (string, []string, bool) {
	if len(arguments) >= 5 && arguments[0] == "-I" && arguments[1] == "-S" && arguments[2] == "-c" {
		program := sha256.Sum256([]byte(arguments[3]))
		argv, _ := json.Marshal(arguments[5:])
		argvSum := sha256.Sum256(argv)
		command := []string{"sdk-program:" + hex.EncodeToString(program[:8]), "argv:" + hex.EncodeToString(argvSum[:8])}
		permissions := arguments[3] == sdkSubnetPermissionsProgram
		account := ""
		if permissions && len(arguments) == 6 {
			var target struct {
				Account string `json:"account"`
			}
			if json.Unmarshal([]byte(arguments[5]), &target) == nil {
				account = target.Account
			}
			command = append(command, arguments[5])
		}
		return account, command, permissions
	}
	account := ""
	for _, argument := range arguments {
		if value, ok := strings.CutPrefix(argument, "--account="); ok {
			account = value
		}
	}
	return account, append([]string(nil), arguments...), len(arguments) > 0 && arguments[0] == "compute"
}
