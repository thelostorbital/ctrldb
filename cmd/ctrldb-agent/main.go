// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

// ctrldb-agent enrolls the controller session into an already verified release.
// The operator-approved IAP/OS Login invocation supplies the independent key
// pin. run-session starts only the installed runner; signed admission still
// authorizes every host operation. No arbitrary command is accepted.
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
	"os/signal"
	"path/filepath"
	"runtime"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostfs"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hostvolumeprep"
)

var releaseKeyBase64 string
var releaseVersion string

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	os.Exit(run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
func run(parent context.Context, args []string, input io.ReadCloser, output, diagnostics io.Writer) int {
	if len(args) > 0 && guestPrograms[args[0]] != nil {
		return guestPrograms[args[0]](parent, args[1:], output, diagnostics)
	}
	// Root-only data-volume preparation and one-shot growth; see hostvolumeprep.
	if len(args) > 0 && args[0] == "volume" {
		return hostvolumeprep.RunVolume(args[1:], input, output)
	}
	if len(args) > 0 && args[0] == "volume-growth" {
		return hostvolumeprep.RunVolumeGrowth(args[1:], input, output)
	}
	if len(args) > 0 && (args[0] == "stage-runtime" || args[0] == "verify-runtime") {
		return runRuntimeTransfer(parent, args, input, output, diagnostics)
	}
	if len(args) > 0 && args[0] == "inspect-automation-quiescence" {
		return inspectInstalled(parent, args[1:], output, diagnostics, "automation-quiescence")
	}
	if len(args) > 0 && args[0] == "inspect-application-users" {
		return inspectInstalled(parent, args[1:], output, diagnostics, "application-users")
	}
	if len(args) > 0 && args[0] == "inspect-health" {
		return inspectInstalled(parent, args[1:], output, diagnostics, "health")
	}
	if len(args) > 0 && args[0] == "application-grace" {
		return inspectInstalled(parent, args[1:], output, diagnostics, "application-grace")
	}
	if len(args) > 0 && args[0] == "scheduled-backup" {
		return scheduledBackup(parent, args[1:], output, diagnostics)
	}
	if len(args) > 0 && args[0] == "publish-health" {
		return publishHealth(parent, args[1:], output, diagnostics)
	}
	if len(args) > 0 && args[0] == "boot-start" {
		return startBoot(parent, args[1:], output, diagnostics)
	}
	if len(args) > 0 && args[0] == "inspect-boot" {
		return inspectBoot(parent, args[1:], output, diagnostics)
	}
	if len(args) > 0 && args[0] == "run-session" {
		return runSession(parent, args[1:], input, output, diagnostics)
	}
	if len(args) > 0 && args[0] == "run-application-rotation-lifecycle-session" {
		return runApplicationRotationLifecycleSession(parent, args[1:], input, output, diagnostics)
	}
	if len(args) > 0 && args[0] == "run-application-rotation-session" {
		return runApplicationRotationSession(parent, args[1:], input, output, diagnostics)
	}
	if len(args) > 0 && args[0] == "run-maintenance-session" {
		return runMaintenanceSession(parent, args[1:], input, output, diagnostics)
	}
	if len(args) > 0 && args[0] == "run-maintenance-resume-session" {
		return runMaintenanceStream(parent, args[1:], input, output, diagnostics, true)
	}
	if len(args) > 0 && args[0] == "inspect-maintenance-admission" {
		return inspectMaintenanceAdmission(parent, args[1:], input, output, diagnostics)
	}
	fail := func(message string) int { _, _ = fmt.Fprintln(diagnostics, message); return 1 }
	if len(args) == 0 || args[0] != "enroll-session" {
		return fail("expected enroll-session")
	}
	flags := flag.NewFlagSet("enroll-session", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	stack := flags.String("stack", "", "installed stack directory")
	pin := flags.String("session-key-sha256", "", "independently reviewed session public key digest")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || filepath.Dir(*stack) != "/opt" || !hostlayout.ValidStackName(filepath.Base(*stack)) || filepath.Clean(*stack) != *stack {
		return fail("invalid enrollment arguments")
	}
	digest, err := hex.DecodeString(*pin)
	if err != nil || len(digest) != 32 || hex.EncodeToString(digest) != *pin {
		return fail("invalid session key pin")
	}
	releaseKey, err := base64.StdEncoding.Strict().DecodeString(releaseKeyBase64)
	if err != nil || len(releaseKey) == 0 || releaseVersion == "" {
		return fail("agent release trust is not configured")
	}
	if parent == nil || parent.Err() != nil || input == nil || runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 {
		return fail("enrollment requires an active root Linux AMD64 session")
	}
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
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
	raw, err := io.ReadAll(io.LimitReader(input, (3<<20)+1))
	if err != nil || len(raw) > 3<<20 || ctx.Err() != nil {
		return fail("enrollment input unavailable or expired")
	}
	var request hostoperation.SessionEnrollmentInput
	if json.Unmarshal(raw, &request) != nil {
		return fail("enrollment input rejected")
	}
	operation, err := hostoperation.ParseRunnerInput(request.RunnerInput, time.Now().UTC())
	if err != nil || operation.StackDirectory() != *stack {
		return fail("enrollment target differs from manifest")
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
	receipt, err := hostoperation.EnrollSession(ctx, root, raw, releaseKey, releaseVersion, *pin)
	if err != nil {
		return fail("enrollment refused or incomplete; preserve files and investigate")
	}
	if json.NewEncoder(output).Encode(receipt) != nil {
		return fail("enrollment result output failed; inspect durable receipt")
	}
	return 0
}
