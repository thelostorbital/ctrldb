// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/runner"
)

// sdkRuntime pins the interpreter selected by the supported Google Cloud CLI
// installation. Only the IAP tunnel executes gcloud, so this local, read-only
// discovery runs only for flows that open a tunnel: once at the flow's entry
// (pinTunnelAtEntry) and again immediately before each tunnel starts. API
// reads and writes use official Go clients and need no Cloud SDK at all.
type sdkRuntime struct {
	root, python string
	version      string
	pythonInfo   os.FileInfo
}

func (runtime sdkRuntime) matches(boundary *processBoundary) bool {
	if boundary == nil || !boundary.executableIdentityMatches() || runtime.root != filepath.Dir(filepath.Dir(boundary.resolvedExecutable)) {
		return false
	}
	info, err := os.Stat(runtime.python)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 &&
		runtime.pythonInfo != nil && os.SameFile(info, runtime.pythonInfo)
}

func discoverSDKRuntime(ctx context.Context, boundary *processBoundary, request runner.Request) (sdkRuntime, error) {
	fail := func() (sdkRuntime, error) { return sdkRuntime{}, &processFailure{kind: processFailureInvalid} }
	if ctx == nil || ctx.Err() != nil || boundary == nil {
		return fail()
	}
	request.Arguments = []string{"info", "--format=json(basic.python_location,basic.version,installation.sdk_root)", "--quiet", "--verbosity=error"}
	result, err := boundary.Run(ctx, request)
	if err != nil {
		return sdkRuntime{}, err
	}
	var wire struct {
		Basic struct {
			Python  string `json:"python_location"`
			Version string `json:"version"`
		} `json:"basic"`
		Installation struct {
			Root string `json:"sdk_root"`
		} `json:"installation"`
	}
	if decodeVersionJSON(result.Stdout, &wire) != nil || !observation.IsSupportedGcloudVersion(wire.Basic.Version) || !filepath.IsAbs(wire.Basic.Python) || !filepath.IsAbs(wire.Installation.Root) {
		return fail()
	}
	root, err := filepath.EvalSymlinks(wire.Installation.Root)
	if err != nil {
		return fail()
	}
	python, err := filepath.EvalSymlinks(wire.Basic.Python)
	if err != nil {
		return fail()
	}
	info, err := os.Stat(python)
	runtime := sdkRuntime{root: root, python: python, pythonInfo: info, version: wire.Basic.Version}
	if err != nil || ctx.Err() != nil || !runtime.matches(boundary) {
		return fail()
	}
	return runtime, nil
}

// pinTunnelSDK runs `gcloud info` through the sealed boundary and requires a
// supported release whose installation root and interpreter belong to the
// resolved executable. It is bounded by the caller's deadline.
func (boundary *processBoundary) pinTunnelSDK(ctx context.Context) error {
	if boundary == nil || ctx == nil || ctx.Err() != nil {
		return &processFailure{kind: processFailureInvalid}
	}
	timeout := sdkCallTimeout
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < timeout {
		timeout = time.Until(deadline)
	}
	if timeout <= 0 {
		return &processFailure{kind: processFailureTimeout}
	}
	request := runner.Request{
		Executable:  boundary.configuredExecutable,
		Environment: append([]runner.EnvironmentVariable(nil), boundary.variables...),
		Timeout:     timeout, StdoutLimitBytes: 64 << 10, StderrLimitBytes: readStderrLimit,
	}
	_, err := discoverSDKRuntime(ctx, boundary, request)
	return err
}

// pinTunnelAtEntry runs pinTunnelSDK at the entry of a flow that will open an
// IAP tunnel, before the flow's first durable record, provider mutation, OS
// Login certificate or access grant. A missing, foreign or unsupported
// installation then stops the flow before it has anything to investigate.
// startIAP still repeats the check immediately before the tunnel starts,
// because the installation can change in between.
func (boundary *processBoundary) pinTunnelAtEntry(ctx context.Context) error {
	if err := boundary.pinTunnelSDK(ctx); err != nil {
		return fmt.Errorf("the local gcloud installation needed for the IAP tunnel is missing, unsupported or not the configured one: %w", err)
	}
	return nil
}
