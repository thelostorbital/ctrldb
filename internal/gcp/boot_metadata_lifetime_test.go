// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"os"
	"path/filepath"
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
