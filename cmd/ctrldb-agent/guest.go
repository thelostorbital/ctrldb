// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostinstall"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

var guestDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)
var guestOperation = regexp.MustCompile(`^op-[0-9a-f]{16}$`)

// guestPrograms are the fixed read-only checks the controller runs through
// the pinned SSH transport after installation. Each prints at most one
// canonical JSON line and only fixed local diagnostics.
var guestPrograms = map[string]func(context.Context, []string, io.Writer, io.Writer) int{
	"control-read":        runControlRead,
	"guest-identity":      runGuestIdentity,
	"verify-installation": runVerifyInstallation,
	"verify-enrollment":   runVerifyEnrollment,
}

func guestPlatform() bool {
	return runtime.GOOS == "linux" && runtime.GOARCH == "amd64"
}

func guestStack(stack string) bool {
	return filepath.Dir(stack) == "/opt" && filepath.Clean(stack) == stack && hostlayout.ValidStackName(filepath.Base(stack))
}

// runControlRead is silent on success: the SSH shell starts the following
// fixed command only after exit status zero.
func runControlRead(parent context.Context, args []string, _ io.Writer, diagnostics io.Writer) int {
	fail := func() int {
		_, _ = fmt.Fprintln(diagnostics, "host control-object read refused; host command was not started")
		return 1
	}
	if parent == nil || parent.Err() != nil || len(args) != 2 || args[0] != "--target" || !guestPlatform() {
		return fail()
	}
	target, err := hostoperation.ParseControlReadTarget(args[1])
	if err != nil {
		return fail()
	}
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	if hostoperation.CheckControlRead(ctx, target) != nil {
		return fail()
	}
	return 0
}

func runGuestIdentity(parent context.Context, args []string, output, diagnostics io.Writer) int {
	fail := func() int { _, _ = fmt.Fprintln(diagnostics, "guest identity unavailable"); return 1 }
	if parent == nil || parent.Err() != nil || len(args) != 0 || !guestPlatform() {
		return fail()
	}
	identity, err := hostoperation.ObserveGuestIdentity(parent)
	if err != nil || json.NewEncoder(output).Encode(identity) != nil {
		return fail()
	}
	return 0
}

func runVerifyInstallation(parent context.Context, args []string, output, diagnostics io.Writer) int {
	fail := func() int {
		_, _ = fmt.Fprintln(diagnostics, "installation readback refused; preserve the installation and investigate")
		return 1
	}
	flags := flag.NewFlagSet("verify-installation", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	stack := flags.String("stack", "", "installed stack directory")
	bundle := flags.String("bundle-sha256", "", "approved release manifest digest")
	key := flags.String("key-sha256", "", "independently verified release key digest")
	signature := flags.String("signature-sha256", "", "independently verified manifest signature digest")
	result := flags.String("result-sha256", "", "original bootstrap result digest")
	operation := flags.String("operation-id", "", "original bootstrap operation")
	if parent == nil || parent.Err() != nil || len(args) != 12 || flags.Parse(args) != nil || flags.NArg() != 0 || !guestStack(*stack) || !guestDigest.MatchString(*bundle) || !guestDigest.MatchString(*key) || !guestDigest.MatchString(*signature) || !guestDigest.MatchString(*result) || !guestOperation.MatchString(*operation) {
		return fail()
	}
	trusted, err := base64.StdEncoding.Strict().DecodeString(releaseKeyBase64)
	if err != nil || len(trusted) == 0 || releaseVersion == "" || !guestPlatform() || os.Geteuid() != 0 {
		return fail()
	}
	if sum := sha256.Sum256(trusted); hex.EncodeToString(sum[:]) != *key {
		return fail()
	}
	ctx, cancel := context.WithTimeout(parent, 25*time.Second)
	defer cancel()
	root, err := os.OpenRoot(filepath.Dir(*stack))
	if err != nil {
		return fail()
	}
	defer func() { _ = root.Close() }()
	observed, err := hostinstall.ReadInstallation(ctx, root, filepath.Base(*stack), *bundle, *key, *signature, *result, *operation, trusted)
	if err != nil || json.NewEncoder(output).Encode(observed) != nil {
		return fail()
	}
	return 0
}

func runVerifyEnrollment(parent context.Context, args []string, output, diagnostics io.Writer) int {
	fail := func() int {
		_, _ = fmt.Fprintln(diagnostics, "enrollment readback refused; preserve files and investigate")
		return 1
	}
	flags := flag.NewFlagSet("verify-enrollment", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	stack := flags.String("stack", "", "installed stack directory")
	key := flags.String("session-key-sha256", "", "independently reviewed session key digest")
	input := flags.String("input-sha256", "", "approved runner input digest")
	result := flags.String("result-sha256", "", "original enrollment acknowledgement digest")
	if parent == nil || parent.Err() != nil || len(args) != 8 || flags.Parse(args) != nil || flags.NArg() != 0 || !guestStack(*stack) || !guestDigest.MatchString(*key) || !guestDigest.MatchString(*input) || !guestDigest.MatchString(*result) || !guestPlatform() || os.Geteuid() != 0 {
		return fail()
	}
	ctx, cancel := context.WithTimeout(parent, 25*time.Second)
	defer cancel()
	root, err := os.OpenRoot(filepath.Dir(*stack))
	if err != nil {
		return fail()
	}
	defer func() { _ = root.Close() }()
	observed, err := hostoperation.ReadEnrollment(ctx, root, filepath.Base(*stack), *key, *input, *result)
	if err != nil || json.NewEncoder(output).Encode(observed) != nil {
		return fail()
	}
	return 0
}
