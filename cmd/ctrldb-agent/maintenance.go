// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostfs"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// inspect-maintenance-admission is a bounded read-only command. The SSH client
// must close stdin after sending one signed envelope. No journal, PITR command,
// service signal or VM operation is reachable from this command.
func inspectMaintenanceAdmission(parent context.Context, args []string, input io.ReadCloser, output, diagnostics io.Writer) int {
	fail := func(message string) int { _, _ = fmt.Fprintln(diagnostics, message); return 1 }
	flags := flag.NewFlagSet("inspect-maintenance-admission", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	stack := flags.String("stack", "", "original enrolled stack directory")
	pin := flags.String("session-key-sha256", "", "independently enrolled controller key digest")
	if flags.Parse(args) != nil || flags.NArg() != 0 || filepath.Dir(*stack) != "/opt" || filepath.Clean(*stack) != *stack || !hostlayout.ValidStackName(filepath.Base(*stack)) {
		return fail("invalid maintenance inspection arguments")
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
		return fail("maintenance inspection requires active root Linux AMD64")
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		select {
		case <-ctx.Done():
			_ = input.Close()
		case <-finished:
		}
	}()
	raw, err := io.ReadAll(io.LimitReader(input, hostoperation.MaxMaintenanceEnvelopeBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > hostoperation.MaxMaintenanceEnvelopeBytes || ctx.Err() != nil {
		return fail("signed maintenance input unavailable")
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
	result, err := hostoperation.InspectEnrolledMaintenanceAdmission(ctx, root, releaseKey, releaseVersion, *pin, raw)
	if err != nil {
		return fail("maintenance admission unverified; preserve original records")
	}
	if json.NewEncoder(output).Encode(result) != nil {
		return fail("maintenance observation output failed")
	}
	return 0
}
