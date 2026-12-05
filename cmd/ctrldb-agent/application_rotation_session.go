// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostfs"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func runApplicationRotationSession(parent context.Context, args []string, input io.ReadCloser, output, diagnostics io.Writer) int {
	return runApplicationRotationSessionMode(parent, args, input, output, diagnostics, false)
}

func runApplicationRotationLifecycleSession(parent context.Context, args []string, input io.ReadCloser, output, diagnostics io.Writer) int {
	return runApplicationRotationSessionMode(parent, args, input, output, diagnostics, true)
}

func runApplicationRotationSessionMode(parent context.Context, args []string, input io.ReadCloser, output, diagnostics io.Writer, lifecycle bool) int {
	fail := func(message string) int { _, _ = fmt.Fprintln(diagnostics, message); return 1 }
	name := "run-application-rotation-session"
	if lifecycle {
		name = "run-application-rotation-lifecycle-session"
	}
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	stack := flags.String("stack", "", "original enrolled stack directory")
	pin := flags.String("session-key-sha256", "", "independently enrolled controller key digest")
	if flags.Parse(args) != nil || flags.NArg() != 0 || filepath.Dir(*stack) != "/opt" || filepath.Clean(*stack) != *stack || !hostlayout.ValidStackName(filepath.Base(*stack)) {
		return fail("invalid application rotation session arguments")
	}
	digest, err := hex.DecodeString(*pin)
	if err != nil || len(digest) != 32 || hex.EncodeToString(digest) != *pin {
		return fail("invalid enrolled controller key pin")
	}
	releaseKey, err := base64.StdEncoding.Strict().DecodeString(releaseKeyBase64)
	if err != nil || len(releaseKey) == 0 || releaseVersion == "" {
		return fail("agent release trust is not configured")
	}
	if parent == nil || parent.Err() != nil || input == nil || output == nil || runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 || os.Getegid() != 0 {
		return fail("application rotation session requires active root Linux AMD64")
	}
	before, err := os.Lstat(*stack)
	if err != nil || !before.IsDir() {
		return fail("original stack unavailable")
	}
	root, err := os.OpenRoot(*stack)
	if err != nil {
		return fail("original stack unavailable")
	}
	defer func() { _ = root.Close() }()
	after, err := root.Stat(".")
	if err != nil || !os.SameFile(before, after) || after.Mode().Perm() != 0700 || !hostfs.RootOwnedByCurrentUser(root) {
		return fail("original stack identity changed")
	}
	ctx, cancel := context.WithTimeout(parent, 30*time.Minute)
	defer cancel()
	defer func() { _ = input.Close() }()
	host, relay := net.Pipe()
	defer func() { _ = host.Close(); _ = relay.Close() }()
	relayDone := make(chan struct{})
	go func() {
		_ = relaySession(ctx, input, output, relay)
		cancel()
		close(relayDone)
	}()
	// Wait for the bounded operation before closing retained host custody.
	serve := hostoperation.ServeEnrolledApplicationRotation
	if lifecycle {
		serve = hostoperation.ServeEnrolledApplicationRotationLifecycle
	}
	err = serve(ctx, root, releaseKey, releaseVersion, *pin, host)
	cancel()
	<-relayDone
	if err != nil {
		return fail("application rotation session incomplete; preserve controller ownership")
	}
	return 0
}
