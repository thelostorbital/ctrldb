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

// Invalid guest-program invocations refuse before any metadata, provider or
// filesystem access, print nothing on stdout and only fixed diagnostics.
func TestGuestProgramsRefuseInvalidInvocations(t *testing.T) {
	digest := strings.Repeat("a", 64)
	for _, args := range [][]string{
		{"control-read"},
		{"control-read", "--target"},
		{"control-read", "--target", "e30="},
		{"control-read", "--target", "not base64;id"},
		{"control-read", "--other", "e30="},
		{"guest-identity", "extra"},
		{"verify-installation"},
		{"verify-installation", "--stack", "/opt/ctrldb-test", "--bundle-sha256", digest, "--key-sha256", digest, "--signature-sha256", digest, "--result-sha256", digest, "--operation-id", "op-0123456789abcdef"},
		{"verify-installation", "--stack", "/tmp/ctrldb-test", "--bundle-sha256", digest, "--key-sha256", digest, "--signature-sha256", digest, "--result-sha256", digest, "--operation-id", "op-0123456789abcdef"},
		{"verify-installation", "--stack", "/opt/ctrldb-test", "--bundle-sha256", digest, "--key-sha256", digest, "--signature-sha256", digest, "--result-sha256", digest, "--operation-id", "op-0123456789abcdef;id"},
		{"verify-enrollment"},
		{"verify-enrollment", "--stack", "/opt/../ctrldb-test", "--session-key-sha256", digest, "--input-sha256", digest, "--result-sha256", digest},
		{"verify-enrollment", "--stack", "/opt/ctrldb-test", "--session-key-sha256", "A" + digest[1:], "--input-sha256", digest, "--result-sha256", digest},
		{"verify-enrollment", "--stack", "/opt/ctrldb-test", "--session-key-sha256", digest, "--input-sha256", digest, "--result-sha256", digest, "--extra", digest},
	} {
		var output, diagnostics bytes.Buffer
		if run(context.Background(), args, io.NopCloser(strings.NewReader("")), &output, &diagnostics) == 0 || output.Len() != 0 || diagnostics.Len() == 0 || strings.Contains(diagnostics.String(), digest) {
			t.Fatal("invalid guest program invocation accepted", args)
		}
	}
}
