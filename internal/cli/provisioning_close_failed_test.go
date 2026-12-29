// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProvisionCloseFailedRefusedInUnstampedBuild(t *testing.T) {
	if liveApply == "enabled" {
		t.Skip("stamped build")
	}
	result := runCLI(t, Providers{}, fixedNow, "provision", "close-failed", "--review", "/tmp/r.json", "--state-dir", "/tmp/x", "--gcloud", "/g", "--confirm-review", "x", "--confirm-environment", "e", "--confirm-operation", "op")
	if result.code != ExitApprovalRequired || result.stdout != "" || !strings.Contains(result.stderr, LiveApplyRefusal) {
		t.Fatalf("unstamped close = %+v", result)
	}
}

func TestProvisionCloseFailedRequiresEveryConfirmation(t *testing.T) {
	previous := liveApply
	liveApply = "enabled"
	t.Cleanup(func() { liveApply = previous })
	full := []string{"--review", "/tmp/r.json", "--state-dir", "/s", "--gcloud", "/g", "--confirm-review", "x", "--confirm-environment", "e", "--confirm-operation", "op"}
	for i := 0; i < len(full); i += 2 {
		args := append([]string{"provision", "close-failed"}, append(append([]string(nil), full[:i]...), full[i+2:]...)...)
		if result := runCLI(t, Providers{}, fixedNow, args...); result.code != ExitUsage || result.stdout != "" {
			t.Fatalf("without %s = %+v", full[i], result)
		}
	}
}

func TestProvisionCloseFailedRefusesUnreadableOrInvalidReview(t *testing.T) {
	previous := liveApply
	liveApply = "enabled"
	t.Cleanup(func() { liveApply = previous })
	dir := t.TempDir()
	bad := filepath.Join(dir, "review.json")
	// A teardown review is not a close review.
	if err := os.WriteFile(bad, []byte(`{"schema":"TeardownReviewV1"}`), 0600); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{"missing": filepath.Join(dir, "absent.json"), "relative": "review.json", "invalid": bad} {
		result := runCLI(t, Providers{}, fixedNow, "provision", "close-failed", "--review", path, "--state-dir", dir, "--gcloud", "/g", "--confirm-review", strings.Repeat("a", 64), "--confirm-environment", "e", "--confirm-operation", "op-0123456789abcdef")
		if result.code != ExitPreconditionFailed || result.stdout != "" {
			t.Fatalf("%s = %+v", name, result)
		}
	}
}

func TestProvisionCloseFailedReviewRequiresAbsoluteOutput(t *testing.T) {
	for name, args := range map[string][]string{
		"relative output": {"--state-dir", "/s", "--apply-operation", "op-0123456789abcdef", "--gcloud", "/g", "--output", "review.json"},
		"no apply":        {"--state-dir", "/s", "--gcloud", "/g", "--output", "/tmp/review.json"},
	} {
		if result := runCLI(t, Providers{}, fixedNow, append([]string{"provision", "close-failed-review"}, args...)...); result.code != ExitUsage || result.stdout != "" {
			t.Fatalf("%s = %+v", name, result)
		}
	}
}
