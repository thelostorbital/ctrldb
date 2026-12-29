// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestAgentBootInspectionRequiresReleaseTrust(t *testing.T) {
	for _, command := range []string{"inspect-boot", "boot-start", "application-grace"} {
		var out, diagnostics bytes.Buffer
		code := run(context.Background(), []string{command, "--stack", "/opt/ctrldb", "--session-key-sha256", strings.Repeat("a", 64)}, nil, &out, &diagnostics)
		if code == 0 || out.Len() != 0 || !strings.Contains(diagnostics.String(), "release trust is not configured") {
			t.Fatal("unstamped boot command accepted", command, diagnostics.String())
		}
	}
}
func TestAgentBootInspectionRejectsUntrustedArguments(t *testing.T) {
	for _, args := range [][]string{
		{}, {"--stack", "/tmp/ctrldb"}, {"--stack", "/opt/../opt/ctrldb"},
		{"--stack", "/opt/ctrldb", "--session-key-sha256", "bad"},
		{"--stack", "/opt/ctrldb", "--session-key-sha256", strings.Repeat("A", 64)},
		{"--stack", "/opt/ctrldb", "--authorization", "untrusted.json"},
		{"--stack", "/opt/ctrldb", "extra"},
	} {
		var out, diagnostics bytes.Buffer
		for _, command := range []string{"inspect-boot", "boot-start", "application-grace"} {
			if run(context.Background(), append([]string{command}, args...), nil, &out, &diagnostics) == 0 || out.Len() != 0 {
				t.Fatal("invalid boot inspection accepted")
			}
		}
		if strings.Contains(diagnostics.String(), "release trust") {
			t.Fatal("invalid arguments reached trust gate")
		}
	}
}

func TestAgentHealthInspectionUsesSameTrustAndInputBoundary(t *testing.T) {
	for _, args := range [][]string{
		{"inspect-automation-quiescence", "--stack", "/opt/ctrldb", "--session-key-sha256", strings.Repeat("a", 64)},
		{"inspect-automation-quiescence", "--stack", "/opt/ctrldb", "--session-key-sha256", strings.Repeat("a", 64), "--force"},
		{"inspect-automation-quiescence", "--stack", "/tmp/ctrldb"},
		{"publish-health", "--stack", "/opt/ctrldb", "--session-key-sha256", strings.Repeat("a", 64)},
		{"publish-health", "--stack", "/opt/ctrldb", "--session-key-sha256", strings.Repeat("a", 64), "--project", "foreign-project"},
		{"publish-health", "--stack", "/tmp/ctrldb"},
		{"scheduled-backup", "--stack", "/opt/ctrldb", "--session-key-sha256", strings.Repeat("a", 64)},
		{"scheduled-backup", "--stack", "/opt/ctrldb", "--session-key-sha256", strings.Repeat("a", 64), "--force"},
		{"scheduled-backup", "--stack", "/opt/../opt/ctrldb"},
		{"inspect-health", "--stack", "/opt/ctrldb", "--session-key-sha256", strings.Repeat("a", 64)},
		{"inspect-health", "--stack", "/tmp/ctrldb"},
		{"inspect-health", "--stack", "/opt/ctrldb", "--session-key-sha256", "bad"},
		{"inspect-health", "--uri", "mongodb://untrusted.invalid"},
		{"inspect-application-users", "--stack", "/opt/ctrldb", "--session-key-sha256", strings.Repeat("a", 64), "--access-receipt-sha256", strings.Repeat("b", 64)},
		{"inspect-application-users", "--stack", "/opt/ctrldb", "--session-key-sha256", strings.Repeat("a", 64)},
		{"inspect-application-users", "--stack", "/opt/ctrldb", "--session-key-sha256", strings.Repeat("a", 64), "--access-receipt-sha256", "invalid"},
		{"inspect-application-users", "--stack", "/opt/ctrldb", "--session-key-sha256", strings.Repeat("a", 64), "--access-receipt-sha256", strings.Repeat("b", 64), "--uri", "mongodb://untrusted.invalid"},
		{"inspect-health", "--stack", "/opt/ctrldb", "--session-key-sha256", strings.Repeat("a", 64), "--access-receipt-sha256", strings.Repeat("b", 64)},
	} {
		var out, diagnostics bytes.Buffer
		if run(context.Background(), args, nil, &out, &diagnostics) == 0 || out.Len() != 0 || diagnostics.Len() == 0 {
			t.Fatal("untrusted health command admitted")
		}
		if strings.Contains(diagnostics.String(), "expected enroll-session") || strings.Contains(diagnostics.String(), "mongodb://") {
			t.Fatal("health command missing or input echoed")
		}
	}
}
