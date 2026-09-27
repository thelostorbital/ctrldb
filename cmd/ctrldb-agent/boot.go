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

	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// inspect-boot is a diagnostic, not an ExecStartPre or activation command.
// Success reports prerequisites only; it never starts services or removes fences.
func inspectBoot(ctx context.Context, args []string, output, diagnostics io.Writer) int {
	return inspectInstalled(ctx, args, output, diagnostics, false)
}

func inspectInstalled(ctx context.Context, args []string, output, diagnostics io.Writer, databaseHealth bool) int {
	fail := func(message string) int { _, _ = fmt.Fprintln(diagnostics, message); return 1 }
	flags := flag.NewFlagSet("inspect-boot", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	stack := flags.String("stack", "", "installed stack directory")
	pin := flags.String("session-key-sha256", "", "independently enrolled public key digest")
	if flags.Parse(args) != nil || flags.NArg() != 0 || filepath.Dir(*stack) != "/opt" || filepath.Clean(*stack) != *stack || !hostlayout.ValidStackName(filepath.Base(*stack)) {
		return fail("invalid boot inspection arguments")
	}
	digest, err := hex.DecodeString(*pin)
	if err != nil || len(digest) != 32 || hex.EncodeToString(digest) != *pin {
		return fail("invalid session key pin")
	}
	releaseKey, err := base64.StdEncoding.Strict().DecodeString(releaseKeyBase64)
	if err != nil || len(releaseKey) == 0 || releaseVersion == "" {
		return fail("agent release trust is not configured")
	}
	if ctx == nil || ctx.Err() != nil || output == nil || runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 || os.Getegid() != 0 {
		return fail("boot inspection requires active root Linux AMD64")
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
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(before, opened) {
		return fail("installed stack identity changed")
	}
	if databaseHealth {
		observation, err := hostoperation.InspectEnrolledDatabaseHealth(ctx, root, releaseKey, releaseVersion, *pin)
		if err != nil {
			return fail("database health prerequisites unverified")
		}
		if json.NewEncoder(output).Encode(observation) != nil {
			return fail("database health output failed")
		}
		if !observation.PrimaryAvailable || !observation.PBMAgentAvailable || !observation.PBMStorageReachable || !observation.PBMStorageConfigured {
			return 1
		}
		return 0
	}
	observation, err := hostoperation.InspectEnrolledBoot(ctx, root, releaseKey, releaseVersion, *pin)
	if err != nil {
		return fail("boot prerequisites unverified; preserve operation and activation records")
	}
	if json.NewEncoder(output).Encode(observation) != nil {
		return fail("boot inspection output failed")
	}
	return 0
}
