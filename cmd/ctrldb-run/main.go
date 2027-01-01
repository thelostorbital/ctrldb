// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

// ctrldb-run executes one admitted native host operation over an inherited
// Unix stream, inherited or connected at the fixed enrolled stack socket.
// The controller key is independently pinned. No network listener, shell
// command, arbitrary socket address or controller private key is accepted.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostfs"
	"github.com/thelostorbital/ctrldb/internal/hostinstall"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

var releaseKeyBase64 string
var releaseVersion string

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	os.Exit(run(ctx, os.Args[1:], os.Stderr))
}
func run(ctx context.Context, args []string, diagnostics io.Writer) int {
	fail := func(message string) int { _, _ = fmt.Fprintln(diagnostics, message); return 1 }
	if len(args) == 0 || args[0] != "initialize" {
		return fail("expected initialize")
	}
	flags := flag.NewFlagSet("initialize", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	stack := flags.String("stack", "", "installed stack directory")
	connect := flags.Bool("connect-controller", false, "connect to the enrolled stack controller socket")
	keyDigest := flags.String("session-key-sha256", "", "independently enrolled controller key digest")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || filepath.Dir(*stack) != "/opt" || !hostlayout.ValidStackName(filepath.Base(*stack)) || filepath.Clean(*stack) != *stack {
		return fail("invalid runner arguments")
	}
	decoded, err := hex.DecodeString(*keyDigest)
	if err != nil || len(decoded) != 32 || hex.EncodeToString(decoded) != *keyDigest {
		return fail("invalid controller key pin")
	}
	releaseKey, err := base64.StdEncoding.Strict().DecodeString(releaseKeyBase64)
	if err != nil || len(releaseKey) == 0 || releaseVersion == "" {
		return fail("runner release trust is not configured")
	}
	if ctx == nil || ctx.Err() != nil || runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 {
		return fail("runner requires an active root Linux AMD64 session")
	}
	before, err := os.Lstat(*stack)
	if err != nil || !before.IsDir() {
		return fail("installed stack unavailable")
	}
	root, err := os.OpenRoot(*stack)
	if err != nil {
		return fail("installed stack unavailable")
	}
	defer func() { _ = root.Close() }()
	after, err := root.Stat(".")
	if err != nil || !os.SameFile(before, after) || after.Mode().Perm() != 0700 || !hostfs.RootOwnedByCurrentUser(root) {
		return fail("installed stack identity rejected")
	}
	sessionKey, err := readPrivateInput(root, "controller-session.pub", ed25519.PublicKeySize)
	sum := sha256.Sum256(sessionKey)
	if err != nil || len(sessionKey) != ed25519.PublicKeySize || hex.EncodeToString(sum[:]) != *keyDigest {
		return fail("enrolled controller key rejected")
	}
	raw, err := readPrivateInput(root, "operation-input.json", 2<<20)
	if err != nil {
		return fail("operation input unavailable")
	}
	input, err := hostoperation.ParseRunnerInput(raw, time.Now().UTC())
	if err != nil || input.StackDirectory() != *stack {
		return fail("operation input or host profile rejected")
	}
	intent, err := readPrivateInput(root, "controller-enrollment.intent.json", 4096)
	if err != nil {
		return fail("enrollment intent unavailable; preserve state and investigate")
	}
	result, err := readPrivateInput(root, "controller-enrollment.result.json", 4096)
	if err != nil || input.VerifyEnrollment(intent, result, *keyDigest, time.Now().UTC()) != nil {
		return fail("enrollment incomplete or inconsistent; preserve state and investigate")
	}
	bundle, err := hostinstall.Inspect(ctx, root, releaseKey)
	if err != nil || bundle.Version() != releaseVersion || bundle.Digest() != input.BundleSHA256() {
		return fail("installed release differs from admitted build")
	}
	conn, err := controllerConnection(ctx, root, *connect)
	if err != nil {
		return fail("controller connection unavailable or peer rejected")
	}
	defer func() { _ = conn.Close() }()
	prepared, err := input.Prepare(ctx, time.Now().UTC().Truncate(time.Second))
	if err != nil {
		return fail("host material preparation rejected")
	}
	defer func() { _ = prepared.Close() }()
	channel, err := prepared.OpenControllerChannel(ctx, conn, root, sessionKey, releaseKey)
	if err != nil {
		return fail("controller admission failed; preserve installed state and any claim")
	}
	defer channel.Close()
	initialized, err := prepared.Initialize(channel.Context())
	if err != nil {
		_ = channel.ReportInitializationFailure(err)
		return fail("initialization incomplete; preserve claim and investigate")
	}
	defer initialized.Close()
	if input.RestoreRehearsal() {
		// An isolated restore target: copied storage, base and PITR restores
		// only. The controller verifies the receipts and deletes the target.
		if channel.ServeRestoreRehearsal(initialized, input.Configuration()) != nil {
			return fail("restore rehearsal ended without a verified final restore (" + channel.EndReason() + "); preserve claim and receipts")
		}
		_, _ = fmt.Fprintln(diagnostics, "restore rehearsal reported")
		return 0
	}
	if channel.ServeProtection(initialized, input.Configuration(), input.Recovery()) != nil {
		return fail("controller session ended without terminal closure (" + channel.EndReason() + "); preserve claim and receipts")
	}
	// The signed boot grant is installed and self-verified for this claim. The
	// controller still verifies quiescence before releasing cloud ownership.
	_, _ = fmt.Fprintln(diagnostics, "normal-operation grant installed")
	return 0
}
