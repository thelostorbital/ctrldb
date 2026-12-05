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

func TestAgentApplicationRotationSessionRequiresReleaseTrust(t *testing.T) {
	for _, command := range []string{"run-application-rotation-session", "run-application-rotation-lifecycle-session"} {
		var output, diagnostics bytes.Buffer
		code := run(context.Background(), []string{command, "--stack", "/opt/ctrldb", "--session-key-sha256", strings.Repeat("a", 64)}, io.NopCloser(strings.NewReader("")), &output, &diagnostics)
		if code == 0 || output.Len() != 0 || !strings.Contains(diagnostics.String(), "release trust is not configured") {
			t.Fatal("unstamped rotation session admitted")
		}
	}
}
func TestAgentApplicationRotationSessionRejectsInvalidTargetsBeforeReading(t *testing.T) {
	for _, command := range []string{"run-application-rotation-session", "run-application-rotation-lifecycle-session"} {
		for _, args := range [][]string{
			{"--stack", "/tmp/foreign", "--session-key-sha256", strings.Repeat("a", 64)},
			{"--stack", "/opt/ctrldb/../foreign", "--session-key-sha256", strings.Repeat("a", 64)},
			{"--stack", "/opt/ctrldb", "--session-key-sha256", strings.Repeat("A", 64)},
			{"--stack", "/opt/ctrldb", "--session-key-sha256", strings.Repeat("a", 64), "unexpected"},
			{"--stack", "/opt/ctrldb", "--session-key-sha256", strings.Repeat("a", 64), "--command", "stop"},
		} {
			var output, diagnostics bytes.Buffer
			if run(context.Background(), append([]string{command}, args...), nil, &output, &diagnostics) == 0 || output.Len() != 0 || !strings.Contains(diagnostics.String(), "invalid") {
				t.Fatal("invalid rotation target reached stdin or host")
			}
		}
	}

}
