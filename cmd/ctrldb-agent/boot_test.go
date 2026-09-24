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
	var out, diagnostics bytes.Buffer
	// No stdin is needed: the command reads only fixed protected host records.
	code := run(context.Background(), []string{"inspect-boot", "--stack", "/opt/ctrldb", "--session-key-sha256", strings.Repeat("a", 64)}, nil, &out, &diagnostics)
	if code == 0 || out.Len() != 0 || !strings.Contains(diagnostics.String(), "release trust is not configured") {
		t.Fatal("unstamped boot diagnostic accepted", diagnostics.String())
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
		if run(context.Background(), append([]string{"inspect-boot"}, args...), nil, &out, &diagnostics) == 0 || out.Len() != 0 {
			t.Fatal("invalid boot inspection accepted")
		}
		if strings.Contains(diagnostics.String(), "release trust") {
			t.Fatal("invalid arguments reached trust gate")
		}
	}
}
