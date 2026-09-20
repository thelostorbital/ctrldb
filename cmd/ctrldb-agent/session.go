// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"

	"github.com/thelostorbital/ctrldb/internal/hostfs"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func runSession(ctx context.Context, args []string, input io.ReadCloser, output, diagnostics io.Writer) int {
	fail := func(message string) int { _, _ = fmt.Fprintln(diagnostics, message); return 1 }
	flags := flag.NewFlagSet("run-session", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	stack := flags.String("stack", "", "enrolled stack directory")
	pin := flags.String("session-key-sha256", "", "independently enrolled public key digest")
	if flags.Parse(args) != nil || flags.NArg() != 0 || filepath.Dir(*stack) != "/opt" || filepath.Clean(*stack) != *stack || !hostlayout.ValidStackName(filepath.Base(*stack)) {
		return fail("invalid session arguments")
	}
	key, err := hex.DecodeString(*pin)
	if err != nil || len(key) != 32 || hex.EncodeToString(key) != *pin {
		return fail("invalid session key pin")
	}
	releaseKey, err := base64.StdEncoding.Strict().DecodeString(releaseKeyBase64)
	if err != nil || len(releaseKey) == 0 || releaseVersion == "" {
		return fail("agent release trust is not configured")
	}
	if ctx == nil || ctx.Err() != nil || input == nil || output == nil || runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 {
		return fail("runner session requires active root Linux AMD64")
	}
	before, err := os.Lstat(*stack)
	if err != nil || !before.IsDir() {
		return fail("enrolled stack unavailable")
	}
	root, err := os.OpenRoot(*stack)
	if err != nil {
		return fail("enrolled stack unavailable")
	}
	defer func() { _ = root.Close() }()
	after, err := root.Stat(".")
	if err != nil || !os.SameFile(before, after) || after.Mode().Perm() != 0700 || !hostfs.RootOwnedByCurrentUser(root) {
		return fail("enrolled stack identity changed")
	}
	session, err := hostoperation.StartEnrolledRunner(ctx, root, releaseKey, releaseVersion, *pin)
	if err != nil {
		return fail("runner launch incomplete; preserve all records and investigate")
	}
	defer session.Close()
	_ = relaySession(session.Context(), input, output, session.Connection())
	return fail("controller session ended without terminal closure; preserve claims and launch records")
}

// SSH's inherited blocking pipes need not support deadlines. This command's
// main goroutine returns on cancellation/disconnection without waiting for a
// blocked pipe copy; main then exits the process. Only two bounded buffers and
// goroutines exist. Closing the runner connection revokes host authority first.
// This is a command transport, not a reusable background service relay.
func relaySession(ctx context.Context, input io.Reader, output io.Writer, conn net.Conn) error {
	failure := errors.New("controller transport ended; preserve operation state")
	if ctx == nil || ctx.Err() != nil || input == nil || output == nil || conn == nil {
		return failure
	}
	defer func() { _ = conn.Close() }()
	ended := make(chan struct{}, 2)
	go func() { _, _ = io.CopyBuffer(conn, input, make([]byte, 32<<10)); ended <- struct{}{} }()
	go func() { _, _ = io.CopyBuffer(output, conn, make([]byte, 32<<10)); ended <- struct{}{} }()
	select {
	case <-ctx.Done():
	case <-ended:
	}
	return failure
}
