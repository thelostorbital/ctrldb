// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

func growthCLIExecuteArgs(t *testing.T) ([]string, provision.DiskGrowthReview) {
	t.Helper()
	approve, review, output := growthCLIApproveArgs(t)
	if result := runCLI(t, Providers{}, review.CreatedAt, approve...); result.code != ExitOK {
		t.Fatal(result)
	}
	return []string{"provision", "grow-execute", "--approval", output, "--current-forecast", approve[5], "--increment-forecast", approve[7], "--state-dir", filepath.Join(t.TempDir(), "missing-state"), "--account", review.Account, "--project", review.Project, "--gcloud", "/missing-reviewed-gcloud"}, review
}

func TestGrowthExecuteRequiresLiveBuildAndEveryExplicitInput(t *testing.T) {
	prior := liveApply
	t.Cleanup(func() { liveApply = prior })
	liveApply = "disabled"
	if got := runCLI(t, Providers{}, fixedNow, "provision", "grow-execute"); got.code != ExitApprovalRequired || !strings.Contains(got.stderr, LiveApplyRefusal) {
		t.Fatal(got)
	}
	liveApply = "enabled"
	args, review := growthCLIExecuteArgs(t)
	for i := 2; i < len(args); i += 2 {
		missing := append(append([]string(nil), args[:i]...), args[i+2:]...)
		if got := runCLI(t, Providers{}, review.CreatedAt, missing...); got.code != ExitUsage || got.stdout != "" {
			t.Fatalf("missing %s: %+v", args[i], got)
		}
	}
	for _, flag := range []string{"--approval", "--current-forecast", "--increment-forecast", "--state-dir", "--gcloud"} {
		changed := append([]string(nil), args...)
		for i, arg := range changed {
			if arg == flag {
				changed[i+1] = "relative"
			}
		}
		if got := runCLI(t, Providers{}, review.CreatedAt, changed...); got.code != ExitUsage {
			t.Fatalf("relative %s: %+v", flag, got)
		}
	}
}

func TestGrowthExecuteRejectsChangedConsentAndForecastsBeforeStateOrSDK(t *testing.T) {
	prior := liveApply
	t.Cleanup(func() { liveApply = prior })
	liveApply = "enabled"
	for _, fault := range []string{"account", "project", "approval", "current-forecast", "increment-forecast", "expired", "valid consent missing state"} {
		t.Run(fault, func(t *testing.T) {
			args, review := growthCLIExecuteArgs(t)
			now, want := review.CreatedAt, ExitApprovalRequired
			if fault == "expired" {
				now, want = review.ValidUntil, ExitStalePlan
			}
			if fault == "valid consent missing state" {
				want = ExitPreconditionFailed
			}
			for i, arg := range args {
				if arg == "--"+fault {
					if fault == "account" || fault == "project" {
						args[i+1] = "wrong"
					} else if err := os.WriteFile(args[i+1], []byte(`{}`), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			got := runCLI(t, Providers{}, now, args...)
			if got.code != want || got.stdout != "" {
				t.Fatalf("%s: %+v", fault, got)
			}
		})
	}
}
