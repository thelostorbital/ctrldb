// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
)

func TestAgentMaintenanceSessionRequiresReleaseTrust(t *testing.T) {
	var output, diagnostics bytes.Buffer
	code := run(context.Background(), []string{"run-maintenance-session", "--stack", "/opt/ctrldb", "--session-key-sha256", strings.Repeat("a", 64)}, io.NopCloser(strings.NewReader("")), &output, &diagnostics)
	if code == 0 || output.Len() != 0 || !strings.Contains(diagnostics.String(), "release trust is not configured") {
		t.Fatal("unstamped maintenance session admitted")
	}
}
func TestAgentMaintenanceSessionRejectsInvalidTargetsBeforeReading(t *testing.T) {
	for _, args := range [][]string{
		{"--stack", "/tmp/foreign", "--session-key-sha256", strings.Repeat("a", 64)},
		{"--stack", "/opt/ctrldb/../foreign", "--session-key-sha256", strings.Repeat("a", 64)},
		{"--stack", "/opt/ctrldb", "--session-key-sha256", strings.Repeat("A", 64)},
		{"--stack", "/opt/ctrldb", "--session-key-sha256", strings.Repeat("a", 64), "unexpected"},
		{"--stack", "/opt/ctrldb", "--session-key-sha256", strings.Repeat("a", 64), "--command", "stop"},
	} {
		var output, diagnostics bytes.Buffer
		if run(context.Background(), append([]string{"run-maintenance-session"}, args...), nil, &output, &diagnostics) == 0 || output.Len() != 0 || !strings.Contains(diagnostics.String(), "invalid") {
			t.Fatal("invalid maintenance target reached stdin or host")
		}
	}
}
