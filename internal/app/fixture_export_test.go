// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/config"
)

// TestExportCLIFixtures regenerates the saved-plan and manifest fixtures the
// CLI golden tests read. It writes only when CTRLDB_UPDATE_FIXTURES=1 so the
// ordinary suite stays read-only; the CLI tests re-validate the saved plan
// through bootstrap.ParseCompiledPlan on every run.
func TestExportCLIFixtures(t *testing.T) {
	if os.Getenv("CTRLDB_UPDATE_FIXTURES") != "1" {
		t.Skip("set CTRLDB_UPDATE_FIXTURES=1 to regenerate internal/cli/testdata fixtures")
	}
	plan := fixturePlan(t)
	encoded, err := plan.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON() unexpected error: %v", err)
	}
	directory := filepath.Join("..", "cli", "testdata")
	if err := os.WriteFile(filepath.Join(directory, "wf-test-plan.json"), encoded, 0o600); err != nil {
		t.Fatalf("write plan fixture: %v", err)
	}
	manifest := fixtureManifestJSON(t)
	if err := os.WriteFile(filepath.Join(directory, "manifest-disposable.json"), manifest, 0o600); err != nil {
		t.Fatalf("write manifest fixture: %v", err)
	}
}

func fixtureManifestJSON(t *testing.T) []byte {
	t.Helper()
	encoded, err := os.ReadFile("../config/testdata/manifest-v1alpha1.yaml")
	if err != nil {
		t.Fatalf("os.ReadFile() unexpected error: %v", err)
	}
	document, err := config.DecodeManifestEnvelope(encoded)
	if err != nil {
		t.Fatalf("config.DecodeManifestEnvelope() unexpected error: %v", err)
	}
	var manifest map[string]any
	if err := json.Unmarshal(document.JSON(), &manifest); err != nil {
		t.Fatalf("json.Unmarshal(manifest) unexpected error: %v", err)
	}
	applyDisposableOverrides(manifest)
	rewritten, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatalf("json.MarshalIndent(manifest) unexpected error: %v", err)
	}
	return append(rewritten, '\n')
}
