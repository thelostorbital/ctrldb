// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Attempt43 (2026-10-17) refused its VM insert because one-minute boot
// metadata evidence expired during the final ownership check and the insert's
// own pre-dispatch revalidation. The evidence must survive that sequence at
// live latency and still expire at the documented bound.
func TestProjectBootMetadataSurvivesLivePreDispatchChecksAndStillExpires(t *testing.T) {
	c, sdk := testReadClient(t, "valid", 30*time.Second)
	// Production clients use the maximum five-minute evidence lifetime.
	c.evidenceTTL = 5 * time.Minute
	if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
		t.Fatal(err)
	}
	scriptResponse(t, sdk, "compute_project-info_describe", projectBootFixture, 0)
	p, err := c.ObserveProjectBootMetadata(context.Background(), "operator@example.invalid", "example-project")
	if err != nil {
		t.Fatal(err)
	}
	if !p.FreshFor("operator@example.invalid", "example-project", fixedClock().Add(90*time.Second)) {
		t.Fatal("metadata expired inside the measured live pre-dispatch window")
	}
	if p.FreshFor("operator@example.invalid", "example-project", fixedClock().Add(bootMetadataEvidenceLifetime)) {
		t.Fatal("metadata outlived its bound")
	}
	if bootMetadataEvidenceLifetime > 5*time.Minute {
		t.Fatal("boot metadata must not outlive general evidence lifetime")
	}
}

// f041c54 widened only the provider reader; the plan review still allowed
// one minute and rejected live plans (attempt44, 2026-10-17). Evidence made
// with the production evidence lifetime must pass the plan review.
func TestBootMetadataEvidenceAtProductionLifetimePassesPlanReview(t *testing.T) {
	now := time.Date(2026, 10, 17, 12, 0, 0, 0, time.UTC)
	evidence := BootMetadataEvidence{"operator@example.invalid", "example-project", "us-central1-a", now, now.Add(bootMetadataEvidenceLifetime), strings.Repeat("a", 64)}
	if _, err := InspectBootMetadataDocument(evidence.JSON(), evidence.account, evidence.project, evidence.zone, now); err != nil {
		t.Fatal("plan review rejects evidence at the reader's lifetime:", err)
	}
	longer := evidence
	longer.validUntil = longer.validUntil.Add(time.Second)
	if _, err := InspectBootMetadataDocument(longer.JSON(), evidence.account, evidence.project, evidence.zone, now); err == nil {
		t.Fatal("plan review accepted evidence beyond the shared bound")
	}
}
