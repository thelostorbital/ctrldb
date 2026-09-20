// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

// ctrldb-run executes one admitted native host operation over an inherited
// Unix stream. The enrolling agent owns FD3 and independently pins its session
// key. No network listener, shell command, or controller private key is accepted.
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
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostfs"
	"github.com/thelostorbital/ctrldb/internal/hostinstall"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hostpeer"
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
	inherited := os.NewFile(3, "controller-channel")
	if inherited == nil {
		return fail("controller channel unavailable")
	}
	conn, err := net.FileConn(inherited)
	_ = inherited.Close()
	if err != nil {
		return fail("controller channel unavailable")
	}
	defer func() { _ = conn.Close() }()
	unix, ok := conn.(*net.UnixConn)
	if !ok {
		return fail("controller channel must be an inherited Unix stream")
	}
	peer, err := hostpeer.Read(unix)
	if err != nil || peer.UID != 0 || peer.GID != 0 {
		return fail("controller peer credentials rejected")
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
		return fail("initialization incomplete; preserve claim and investigate")
	}
	defer initialized.Close()
	if channel.ServeProtection(initialized, input.Configuration()) != nil {
		return fail("controller session ended without terminal closure; preserve claim and receipts")
	}
	return fail("terminal operation closure is not implemented; preserve claim and receipts")
}
