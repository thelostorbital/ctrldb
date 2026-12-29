// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"os"
	"testing"
	"time"
)

// Explicitly scoped permission evaluations only; no object access or mutation.
func TestGoogleContextIAMBatchInstalled(t *testing.T) {
	path := os.Getenv("CTRLDB_TEST_CONTEXT_IAM_BATCH_TARGET")
	if path == "" {
		t.Skip("explicit contextual IAM matrix not configured")
	}
	raw, err := os.ReadFile(path)
	var target sdkIAMContextBatchTarget
	if err != nil || len(raw) > 128<<10 || decodeProviderJSON(raw, &target, false) != nil || !target.valid() {
		t.Fatal("invalid private contextual IAM matrix")
	}
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Fatal("explicit ADC required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	result, err := newGoogleIdentityReader(filename).contextIAMBatch(ctx, target)
	if err != nil {
		t.Fatal("live contextual IAM matrix failed", err)
	}
	var probes []backupAccessProbe
	for _, p := range target.Probes {
		probes = append(probes, backupAccessProbe{Probe: p, Expectation: backupAccessGranted})
	}
	if decisions, err := parseIAMContextBatch(result, target, probes); err != nil || len(decisions) != len(probes) {
		t.Fatal("live matrix did not prove known grants")
	}
	t.Log("verified ordered exact tuples and four decision fields; no object reads or cloud mutations")
}
