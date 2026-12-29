// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"os"
	"testing"
	"time"
)

// One explicitly scoped evaluation; no IAM or Storage mutations.
func TestGoogleContextIAMInstalled(t *testing.T) {
	path := os.Getenv("CTRLDB_TEST_CONTEXT_IAM_TARGET")
	if path == "" {
		t.Skip("explicit contextual IAM read target not configured")
	}
	raw, err := os.ReadFile(path)
	var target sdkIAMContextTarget
	if err != nil || len(raw) > 64<<10 || decodeProviderJSON(raw, &target, false) != nil || !target.valid() {
		t.Fatal("invalid private contextual IAM target")
	}
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Fatal("explicit ADC required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	result, err := newGoogleIdentityReader(filename).contextIAM(ctx, target)
	if err != nil {
		t.Fatal("live contextual IAM observation failed", err)
	}
	if _, err := parseBackupAccessDecision(result, target, backupAccessGranted); err != nil {
		t.Fatal("live exact context did not prove known grant")
	}
	t.Log("verified exact principal/resource/condition tuple and all four decision fields; no cloud mutations")
}
