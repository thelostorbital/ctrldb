// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"
)

// Compare the entire public review against the former full-wire decoder. This
// oracle deliberately reads saved plan bytes, not the new detached View.
func TestPlanReviewProjectionMatchesCanonicalWire(t *testing.T) {
	for _, mode := range []string{"plain", "boot-escrow"} {
		t.Run(mode, func(t *testing.T) {
			request, _ := requestFixture(t)
			if mode == "boot-escrow" {
				request, _ = escrowPlanFixture(t)
				request.BootImage = diskImageFixture(t, request)
				request.BootMetadata = metadataReviewFixture(t, request, request.Now.Add(20*time.Second))
			}
			original, err := Compile(request)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := Parse(original.JSON())
			if err != nil {
				t.Fatal(err)
			}
			var wire planWire
			if json.Unmarshal(original.JSON(), &wire) != nil {
				t.Fatal("fixture wire")
			}
			wire.Schema, wire.ExpiresAt, wire.EvidenceExpiresAt = "ProvisioningPlanV1", *wire.EvidenceExpiresAt, nil
			legacy, err := Parse(rehashReview(t, wire))
			if err != nil {
				t.Fatal(err)
			}
			for _, plan := range []Plan{original, parsed, legacy} {
				for _, offset := range []time.Duration{-time.Nanosecond, 0, 20 * time.Second, time.Minute, time.Hour} {
					at := request.Now.Add(offset)
					expected, err := planReviewWireOracle(plan, at)
					if err != nil {
						t.Fatal(err)
					}
					actual, err := plan.Review(at)
					if err != nil {
						t.Fatal(err)
					}
					want, err := json.Marshal(expected)
					if err != nil {
						t.Fatal(err)
					}
					got, err := json.Marshal(actual)
					if err != nil || !bytes.Equal(got, want) {
						t.Fatal("complete public review changed", offset, err)
					}
				}
			}
		})
	}
}

func TestPlanReviewProjectionRejectsChangedMetadata(t *testing.T) {
	request, _ := requestFixture(t)
	original, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"expiry", "evidence expiry", "identity", "resources", "steps", "blockers"} {
		t.Run(field, func(t *testing.T) {
			plan, err := Parse(original.JSON())
			if err != nil {
				t.Fatal(err)
			}
			var metadata planReviewMetadata
			if json.Unmarshal(plan.reviewMetadata, &metadata) != nil {
				t.Fatal("metadata")
			}
			switch field {
			case "expiry":
				metadata.View.ExpiresAt = metadata.View.ExpiresAt.Add(time.Hour)
			case "evidence expiry":
				metadata.View.EvidenceExpiresAt = metadata.View.EvidenceExpiresAt.Add(time.Hour)
			case "identity":
				metadata.View.Project = "other-project"
			case "resources":
				metadata.View.Resources[0].Name = "other-resource"
			case "steps":
				metadata.View.Steps[1].After = nil
			case "blockers":
				metadata.View.Blockers = nil
			}
			changed, err := json.Marshal(metadata)
			if err != nil || bytes.Equal(changed, plan.reviewMetadata) {
				t.Fatal("tamper fixture", err)
			}
			plan.reviewMetadata = changed
			if _, err := plan.Review(request.Now); err == nil {
				t.Fatal("changed projection accepted")
			}
		})
	}
}

func TestPlanReviewProjectionReturnsDetachedNestedData(t *testing.T) {
	request, _ := escrowPlanFixture(t)
	request.BootImage = diskImageFixture(t, request)
	plan, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	view, err := plan.Review(request.Now)
	if err != nil || view.BootImage == nil || len(view.HostResourceReads.Targets) == 0 {
		t.Fatal("fixture", err)
	}
	before, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	view.BootImage.Image.Name = "other-image"
	view.HostResourceReads.Targets[0].Project = "other-project"
	view.Resources[0].Name = "other-resource"
	view.Steps[1].After[0] = "other-step"
	view.Blockers[0] = "other-blocker"
	view.Plan[0] = '!'
	again, err := plan.Review(request.Now)
	if err != nil {
		t.Fatal(err)
	}
	after, err := json.Marshal(again)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("returned data mutated sealed projection", err)
	}
}

func planReviewWireOracle(p Plan, now time.Time) (Review, error) {
	if now.IsZero() || len(p.encoded) == 0 || len(p.encoded) > MaxPlanBytes || len(p.reviewMetadata) == 0 || p.reviewSeal == ([sha256.Size]byte{}) || p.reviewSeal != sealPlanReview(p.encoded, p.reviewMetadata) {
		return Review{}, rejected("inspection clock or validated plan unavailable")
	}
	var wire planWire
	var metadata planReviewMetadata
	if json.Unmarshal(p.encoded, &wire) != nil || json.Unmarshal(p.reviewMetadata, &metadata) != nil {
		return Review{}, rejected("inspection document")
	}
	validity := "current"
	if now.Before(wire.CreatedAt) {
		validity = "not-yet-valid"
	} else if !now.Before(wire.ExpiresAt) {
		validity = "expired"
	}
	evidenceUntil := wire.ExpiresAt
	if wire.EvidenceExpiresAt != nil {
		evidenceUntil = *wire.EvidenceExpiresAt
	}
	evidenceValidity := "current"
	if now.Before(wire.CreatedAt) {
		evidenceValidity = "not-yet-valid"
	} else if !now.Before(evidenceUntil) {
		evidenceValidity = "expired"
	}
	var image *BootImageReview
	if len(wire.BootImage) > 0 {
		image = &BootImageReview{}
		if json.Unmarshal(wire.BootImage, image) != nil {
			return Review{}, rejected("image review")
		}
	}
	return Review{HostResourceReads: metadata.HostResourceReads, PolicySHA256: metadata.PolicySHA256, NetworkPermissions: metadata.NetworkPermissions, MonthlyCostCeilingMicros: metadata.MonthlyCostCeilingMicros, EnforceCostCeiling: metadata.EnforceCostCeiling, CreatedAt: wire.CreatedAt, EvidenceExpiresAt: evidenceUntil, EvidenceValidity: evidenceValidity, BootImage: image, Schema: "ProvisioningReviewV1", InspectedAt: now.UTC(), Validity: validity, DocumentSHA256: wire.DocumentSHA256, Plan: p.JSON(), Account: wire.Account, Project: wire.Project, Environment: wire.Environment, ExpiresAt: wire.ExpiresAt, Resources: wire.Resources, Steps: wire.Steps, Blockers: wire.Blockers}, nil
}
