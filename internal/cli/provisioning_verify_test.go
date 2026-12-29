// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"path/filepath"
	"testing"
)

func TestProvisionVerifyRequiresTheCompletedApplyAndGcloud(t *testing.T) {
	for name, args := range map[string][]string{
		"no state":  {"--apply-operation", "op-0123456789abcdef", "--gcloud", "/g"},
		"no apply":  {"--state-dir", "/s", "--gcloud", "/g"},
		"no gcloud": {"--state-dir", "/s", "--apply-operation", "op-0123456789abcdef"},
		"extra":     {"--state-dir", "/s", "--apply-operation", "op-0123456789abcdef", "--gcloud", "/g", "more"},
	} {
		if result := runCLI(t, Providers{}, fixedNow, append([]string{"provision", "verify"}, args...)...); result.code != ExitUsage || result.stdout != "" {
			t.Fatalf("%s = %+v", name, result)
		}
	}
}

func TestProvisionVerifyRefusesAMissingStateDirectory(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent")
	if result := runCLI(t, Providers{}, fixedNow, "provision", "verify", "--state-dir", missing, "--apply-operation", "op-0123456789abcdef", "--gcloud", "/g"); result.code != ExitPreconditionFailed || result.stdout != "" {
		t.Fatalf("missing state = %+v", result)
	}
}
