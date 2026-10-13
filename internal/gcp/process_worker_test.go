// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

// fakeWorkerSDK is an SDK root whose in-process gcloud echoes, fails, sleeps
// or floods, and whose bin/gcloud process answers differently, so a test
// can tell which path served a read.
func fakeWorkerSDK(t *testing.T, gcloudMain string) (root, python string) {
	t.Helper()
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if info, err := os.Stat(filepath.Join(dir, "python3")); err == nil && info.Mode().IsRegular() {
			python, _ = filepath.EvalSymlinks(filepath.Join(dir, "python3"))
			break
		}
	}
	if python == "" {
		t.Skip("python3 is required")
	}
	root, _ = filepath.EvalSymlinks(t.TempDir())
	files := map[string]string{
		"lib/googlecloudsdk/__init__.py":      "",
		"lib/googlecloudsdk/core/__init__.py": "",
		"lib/googlecloudsdk/core/log.py":      "def Reset(out, err):\n    pass\n",
		"lib/googlecloudsdk/gcloud_main.py":   gcloudMain,
		"bin/gcloud":                          "#!/bin/sh\necho \"process: $*\"\n",
	}
	for name, content := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(closeSDKWorkers)
	return root, python
}

const fakeGcloudMain = `import sys, time
class CLI:
    def Execute(self, args):
        if args[0] == "echo":
            print(" ".join(args[1:]))
        elif args[0] == "fail":
            sys.stderr.write("boom\n")
            raise SystemExit(5)
        elif args[0] == "sleep":
            time.sleep(30)
        elif args[0] == "flood":
            print("x" * 4096)
def CreateCLI(surfaces):
    return CLI()
`

func workerBoundary(t *testing.T, root, python string) *processBoundary {
	t.Helper()
	boundary, err := newProcessBoundary(filepath.Join(root, "bin", "gcloud"), validProcessEnvironment())
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(python)
	if err != nil {
		t.Fatal(err)
	}
	enableSDKWorkers(boundary, sdkRuntime{root: root, python: python, pythonInfo: info})
	return boundary
}

func cliRequest(args ...string) runner.Request {
	return runner.Request{Arguments: args, Environment: validProcessEnvironment(), Timeout: 20 * time.Second, StdoutLimitBytes: 1024, StderrLimitBytes: 1024}
}

func TestSDKWorkerServesReadsLikeTheirProcesses(t *testing.T) {
	root, python := fakeWorkerSDK(t, fakeGcloudMain)
	boundary := workerBoundary(t, root, python)
	ctx := context.Background()
	request := cliRequest("echo", "hello")
	request.Executable = boundary.configuredExecutable
	for range 3 {
		result, err := boundary.Run(ctx, request)
		if err != nil || string(result.Stdout) != "hello\n" || result.ExitCode != 0 {
			t.Fatal("worker read", string(result.Stdout), err)
		}
	}
	// A fixed SDK program of the same interpreter and root.
	program := runner.Request{Arguments: []string{"-I", "-S", "-c", "import sys\nprint(sys.argv[1:] == [sys.argv[1], 'data'])\n", root, "data"}, Timeout: 20 * time.Second, StdoutLimitBytes: 1024, StderrLimitBytes: 1024}
	if result, err := runPinnedProcess(ctx, program, python, boundary.environment); err != nil || string(result.Stdout) != "True\n" {
		t.Fatal("worker program", string(result.Stdout), err)
	}
	// Exit status and limits are a process's.
	request.Arguments = []string{"fail"}
	result, err := boundary.Run(ctx, request)
	var failure *processFailure
	if !errors.As(err, &failure) || failure.kind != processFailureExit || failure.exitCode != 5 || result.Stdout != nil || result.ExitCode != 5 {
		t.Fatal("worker exit status", result, err)
	}
	request.Arguments = []string{"flood"}
	if _, err := boundary.Run(ctx, request); !errors.As(err, &failure) || failure.kind != processFailureStdoutLimit {
		t.Fatal("worker stdout limit", err)
	}
	// A timed-out read kills its worker; the next read gets a new one.
	request.Arguments, request.Timeout = []string{"sleep"}, time.Second
	if _, err := boundary.Run(ctx, request); !errors.As(err, &failure) || failure.kind != processFailureTimeout {
		t.Fatal("worker timeout", err)
	}
	request.Arguments, request.Timeout = []string{"echo", "again"}, 20*time.Second
	if result, err := boundary.Run(ctx, request); err != nil || string(result.Stdout) != "again\n" {
		t.Fatal("worker after timeout", string(result.Stdout), err)
	}
	// gcloud storage always runs as a process.
	request.Arguments = []string{"storage", "cat", "gs://example/object"}
	if result, err := boundary.Run(ctx, request); err != nil || string(result.Stdout) != "process: storage cat gs://example/object\n" {
		t.Fatal("storage used a worker", string(result.Stdout), err)
	}
	// Mutations never use a worker.
	mutation := runner.Request{Arguments: []string{"echo", "write"}, Timeout: 20 * time.Second, StdoutLimitBytes: 1024, StderrLimitBytes: 1024}
	if result, err := runPinnedProcessCapture(ctx, mutation, boundary.resolvedExecutable, boundary.environment, "network"); err != nil || !strings.HasPrefix(string(result.Stdout), "process: ") {
		t.Fatal("mutation used a worker", string(result.Stdout), err)
	}
}

func TestSDKWorkerThatCannotServeFallsBackToProcesses(t *testing.T) {
	root, python := fakeWorkerSDK(t, "import os\nos._exit(0)\n")
	boundary := workerBoundary(t, root, python)
	request := cliRequest("echo", "hello")
	request.Executable = boundary.configuredExecutable
	for range 2 {
		result, err := boundary.Run(context.Background(), request)
		if err != nil || string(result.Stdout) != "process: echo hello\n" {
			t.Fatal("fallback read", string(result.Stdout), err)
		}
	}
	pool, _, ok := routeSDKWorker(boundary.resolvedExecutable, boundary.environment, request.Arguments)
	if !ok || !pool.disabled {
		t.Fatal("broken worker pool still enabled")
	}
}
