// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

func vmRestartCLIArgs(t *testing.T, action string) ([]string, time.Time) {
	t.Helper()
	args, now, approval := vmCLIApproveArgs(t, false)
	raw, err := os.ReadFile(args[3])
	if err != nil {
		t.Fatal(err)
	}
	review, err := provision.ParseVMMaintenanceReview(raw)
	if err != nil {
		t.Fatal(err)
	}
	review.Action = action
	raw, err = json.Marshal(review)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(args[3], raw, 0600); err != nil {
		t.Fatal(err)
	}
	values := map[string]string{}
	for i, arg := range args {
		if arg == "--confirm-action" {
			args[i+1] = action
		}
		if arg == "--confirm-review" {
			args[i+1] = growthArtifactHash(raw)
		}
		if strings.HasPrefix(arg, "--") && i+1 < len(args) {
			values[arg] = args[i+1]
		}
	}
	if got := runCLI(t, Providers{}, now, args...); got.code != ExitOK {
		t.Fatal(got)
	}
	return []string{"provision", "vm-restart", "--approval", approval, "--running-forecast", values["--running-forecast"], "--retained-forecast", values["--retained-forecast"], "--state-dir", filepath.Join(t.TempDir(), "missing-state"), "--account", review.Account, "--project", review.Project, "--gcloud", "/missing-reviewed-gcloud", "--controller-public-key", "/missing-controller.pub", "--controller-agent-socket", "/missing-agent.sock", "--max-recovery-bytes", "1048576"}, now
}

func TestVMRestartRequiresLiveBuildAndExplicitInputs(t *testing.T) {
	prior := liveApply
	t.Cleanup(func() { liveApply = prior })
	liveApply = "disabled"
	if got := runCLI(t, Providers{}, fixedNow, "provision", "vm-restart"); got.code != ExitApprovalRequired || !strings.Contains(got.stderr, LiveApplyRefusal) {
		t.Fatal(got)
	}
	liveApply = "enabled"
	args, now := vmRestartCLIArgs(t, "restart")
	for i := 2; i < len(args); i += 2 {
		missing := append(append([]string(nil), args[:i]...), args[i+2:]...)
		if got := runCLI(t, Providers{}, now, missing...); got.code != ExitUsage || got.stdout != "" {
			t.Fatalf("missing %s: %+v", args[i], got)
		}
	}
	for _, flag := range []string{"--approval", "--running-forecast", "--retained-forecast", "--state-dir", "--gcloud", "--controller-public-key", "--controller-agent-socket", "--max-recovery-bytes"} {
		changed := append([]string(nil), args...)
		for i, arg := range changed {
			if arg == flag {
				changed[i+1] = "relative"
			}
		}
		if got := runCLI(t, Providers{}, now, changed...); got.code != ExitUsage {
			t.Fatalf("invalid %s: %+v", flag, got)
		}
	}
	for _, limit := range []string{"0", "-1", "1099511627777"} {
		changed := append([]string(nil), args...)
		changed[len(changed)-1] = limit
		if got := runCLI(t, Providers{}, now, changed...); got.code != ExitUsage {
			t.Fatal(limit, got)
		}
	}
}

func TestVMRestartRejectsChangedConsentBeforeStateKeyOrSDK(t *testing.T) {
	prior := liveApply
	t.Cleanup(func() { liveApply = prior })
	liveApply = "enabled"
	for _, fault := range []string{"account", "project", "approval", "running-forecast", "retained-forecast", "expired", "stop approval", "missing state", "missing key"} {
		t.Run(fault, func(t *testing.T) {
			action := "restart"
			if fault == "stop approval" {
				action = "stop"
			}
			args, now := vmRestartCLIArgs(t, action)
			want := ExitApprovalRequired
			switch fault {
			case "expired":
				now = now.Add(time.Hour)
				want = ExitStalePlan
			case "missing state", "missing key":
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
				if fault == "missing key" && arg == "--state-dir" {
					args[i+1] = t.TempDir()
				}
			}
			got := runCLI(t, Providers{}, now, args...)
			if got.code != want || got.stdout != "" {
				t.Fatalf("%s: %+v", fault, got)
			}
		})
	}
}
