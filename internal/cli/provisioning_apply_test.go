// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestProvisionApplyRefusedInUnstampedBuild(t *testing.T) {
	if liveApply == "enabled" {
		t.Skip("stamped build")
	}
	result := runCLI(t, Providers{}, fixedNow, "provision", "apply", "--state-dir", "/tmp/x", "--approval", "approval.json")
	if result.code != ExitApprovalRequired || result.stdout != "" || !strings.Contains(result.stderr, LiveApplyRefusal) {
		t.Fatalf("unstamped apply = %+v", result)
	}
}

func TestProvisionApplySplitsOnlyItsOwnFlags(t *testing.T) {
	apply, cost, ok := splitApplyArguments([]string{"--plan", "p.json", "--state-dir", "/s", "--seconds=60", "--host-runtime=/r", "--confirm-operation", "op-1", "--approval", "a.json", "--host-release-key-sha256", "abc"})
	if !ok || !slices.Equal(apply, []string{"--state-dir", "/s", "--host-runtime=/r", "--confirm-operation", "op-1", "--host-release-key-sha256", "abc"}) || !slices.Equal(cost, []string{"--plan", "p.json", "--seconds=60", "--approval", "a.json"}) {
		t.Fatal("split", apply, cost)
	}
	if _, _, ok := splitApplyArguments([]string{"--state-dir"}); ok {
		t.Fatal("missing apply flag value accepted")
	}
}

func TestProvisionApplyRequiresConfirmationRuntimeAndApproval(t *testing.T) {
	previous := liveApply
	liveApply = "enabled"
	t.Cleanup(func() { liveApply = previous })
	release := []string{"--host-bootstrap", "b", "--host-bootstrap-sha256", "x", "--host-release", "r", "--host-release-key", "k", "--host-release-key-sha256", "y"}
	for name, c := range map[string]struct {
		args []string
		code int
	}{
		"no confirmation": {append([]string{"provision", "apply", "--state-dir", "/s", "--host-runtime", "/r", "--approval", "a"}, release...), ExitUsage},
		"no runtime":      {append([]string{"provision", "apply", "--state-dir", "/s", "--confirm-operation", "op", "--approval", "a"}, release...), ExitUsage},
		"no release":      {[]string{"provision", "apply", "--state-dir", "/s", "--host-runtime", "/r", "--confirm-operation", "op", "--approval", "a"}, ExitUsage},
		"no approval":     {append([]string{"provision", "apply", "--state-dir", "/s", "--host-runtime", "/r", "--confirm-operation", "op"}, release...), ExitApprovalRequired},
	} {
		if result := runCLI(t, Providers{}, fixedNow, c.args...); result.code != c.code || result.stdout != "" {
			t.Fatalf("%s = %+v", name, result)
		}
	}
}

func TestOperatorHolderPersistsPrivateWorkstationIdentity(t *testing.T) {
	home := t.TempDir()
	run := &invocation{environment: Environment{HomeDir: func() (string, error) { return home, nil }}}
	first, err := run.operatorHolder("operator@example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	second, err := run.operatorHolder("operator@example.invalid")
	if err != nil || first.WorkstationID != second.WorkstationID || first.SessionID == second.SessionID || first.PID != int64(os.Getpid()) || first.Hostname != strings.ToLower(first.Hostname) {
		t.Fatal("holder identity", first, second, err)
	}
	path := filepath.Join(home, ".config", "ctrldb", "workstation-id")
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm()&0077 != 0 {
		t.Fatal("workstation identity not private", err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := run.operatorHolder("operator@example.invalid"); err == nil {
		t.Fatal("readable workstation identity accepted")
	}
}
