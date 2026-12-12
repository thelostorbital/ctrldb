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

func TestAgentRefusesUnstampedEnrollment(t *testing.T) {
	var output, diagnostics bytes.Buffer
	code := run(context.Background(), []string{"enroll-session", "--stack", "/opt/ctrldb", "--session-key-sha256", strings.Repeat("a", 64)}, io.NopCloser(strings.NewReader("untrusted")), &output, &diagnostics)
	if code == 0 || output.Len() != 0 || !strings.Contains(diagnostics.String(), "release trust is not configured") {
		t.Fatal("unstamped agent accepted enrollment", code, diagnostics.String())
	}
}
func TestAgentRejectsUnknownOperationsAndArguments(t *testing.T) {
	for _, args := range [][]string{nil, {"exec"}, {"enroll-session"}, {"enroll-session", "--stack", "/tmp/ctrldb"}} {
		var output, diagnostics bytes.Buffer
		if run(context.Background(), args, io.NopCloser(strings.NewReader("")), &output, &diagnostics) == 0 || output.Len() != 0 {
			t.Fatal("invalid enrollment command accepted")
		}
	}
}
