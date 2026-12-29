// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	return inspectInstalled(ctx, args, output, diagnostics, "boot")
}

func startBoot(ctx context.Context, args []string, output, diagnostics io.Writer) int {
	return inspectInstalled(ctx, args, output, diagnostics, "boot-start")
}

// publish-health is the health timer's only command: one bounded observation
// and one metric write. It never repairs, restarts or backs up anything.
func publishHealth(ctx context.Context, args []string, output, diagnostics io.Writer) int {
	return inspectInstalled(ctx, args, output, diagnostics, "publish")
}

// scheduled-backup is the backup timer's only command: at most one PBM base
// backup per UTC day, followed to a terminal state and reported. It is never
// retried; an existing record for the day is authoritative.
func scheduledBackup(ctx context.Context, args []string, output, diagnostics io.Writer) int {
	return inspectInstalled(ctx, args, output, diagnostics, "backup")
}

func inspectInstalled(ctx context.Context, args []string, output, diagnostics io.Writer, mode string) int {
	fail := func(message string) int { _, _ = fmt.Fprintln(diagnostics, message); return 1 }
	flags := flag.NewFlagSet(mode, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	stack := flags.String("stack", "", "installed stack directory")
	pin := flags.String("session-key-sha256", "", "independently enrolled public key digest")
	var accessReceipt *string
	if mode == "application-users" {
		accessReceipt = flags.String("access-receipt-sha256", "", "original receipt digest pinned by controller history")
	}
	if flags.Parse(args) != nil || flags.NArg() != 0 || filepath.Dir(*stack) != "/opt" || filepath.Clean(*stack) != *stack || !hostlayout.ValidStackName(filepath.Base(*stack)) {
		return fail("invalid boot inspection arguments")
	}
	digest, err := hex.DecodeString(*pin)
	if err != nil || len(digest) != 32 || hex.EncodeToString(digest) != *pin {
		return fail("invalid session key pin")
	}
	if accessReceipt != nil {
		digest, err := hex.DecodeString(*accessReceipt)
		if err != nil || len(digest) != 32 || hex.EncodeToString(digest) != *accessReceipt {
			return fail("invalid original access receipt digest")
		}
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
	if mode == "application-users" {
		observation, err := hostoperation.InspectEnrolledApplicationUsers(ctx, root, releaseKey, releaseVersion, *pin, *accessReceipt)
		if err != nil {
			return fail("application user identity or connection evidence unavailable")
		}
		if json.NewEncoder(output).Encode(observation) != nil {
			return fail("application user inspection output failed")
		}
		return 0
	}
	if mode == "boot-start" {
		result, err := hostoperation.StartEnrolledBoot(ctx, root, releaseKey, releaseVersion, *pin)
		if err != nil {
			return fail("guarded boot startup refused or incomplete; preserve durable records and investigate")
		}
		if json.NewEncoder(output).Encode(result) != nil {
			return fail("guarded boot result output failed; inspect durable records")
		}
		return 0
	}
	if mode == "automation-quiescence" {
		observation, err := hostoperation.InspectEnrolledAutomationQuiescence(ctx, root, releaseKey, releaseVersion, *pin)
		if err != nil {
			code := fail("host automation is not proven quiescent; preserve records and investigate")
			// The exit status names the refusing host check by number
			// (AutomationQuiescenceExitBase + step); it carries no host text.
			var step hostoperation.AutomationQuiescenceStepError
			if errors.As(err, &step) && step.Step > 0 && step.Step <= hostoperation.MaxAutomationQuiescenceStep {
				return hostoperation.AutomationQuiescenceExitBase + step.Step
			}
			return code
		}
		if json.NewEncoder(output).Encode(observation) != nil {
			return fail("automation quiescence output failed")
		}
		return 0
	}
	if mode == "application-grace" {
		result, err := hostoperation.RunEnrolledApplicationGrace(ctx, root, releaseKey, releaseVersion, *pin)
		if err != nil {
			return fail("application grace retirement refused, failed or uncertain; preserve durable records and investigate")
		}
		if json.NewEncoder(output).Encode(result) != nil {
			return fail("application grace result output failed; inspect durable records")
		}
		return 0
	}
	if mode == "backup" {
		result, err := hostoperation.RunEnrolledScheduledBackup(ctx, root, releaseKey, releaseVersion, *pin)
		if json.NewEncoder(output).Encode(result) != nil {
			return fail("scheduled backup output failed; inspect durable records")
		}
		if err != nil {
			return fail("scheduled backup refused, failed or uncertain; preserve records and investigate")
		}
		return 0
	}
	if mode == "publish" {
		publication, err := hostoperation.PublishEnrolledHealth(ctx, root, releaseKey, releaseVersion, *pin)
		if err != nil {
			return fail("health publication incomplete; absence alerts report the gap")
		}
		if json.NewEncoder(output).Encode(publication) != nil {
			return fail("health publication output failed")
		}
		if !publication.Complete {
			return 1
		}
		return 0
	}
	if mode == "health" {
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
