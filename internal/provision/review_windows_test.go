// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"encoding/json"
	"testing"
	"time"
)

func TestReviewWindowDoesNotRenewProviderEvidence(t *testing.T) {
	request, _ := requestFixture(t)
	request.BootMetadata = metadataReviewFixture(t, request, request.Now.Add(20*time.Second))
	plan, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	review, err := plan.Review(request.Now.Add(time.Minute))
	if err != nil || review.Validity != "current" || review.EvidenceValidity != "expired" || review.ApprovalReady || !review.ExpiresAt.Equal(request.Now.Add(time.Hour)) || !review.EvidenceExpiresAt.Equal(request.Now.Add(20*time.Second)) {
		t.Fatal("review and observation windows conflated", err)
	}
	if request.Configuration.PlanValidity() != time.Hour {
		t.Fatal("manifest validity lost")
	}
	var wire planWire
	if json.Unmarshal(plan.JSON(), &wire) != nil {
		t.Fatal("fixture")
	}
	for _, fault := range []string{"missing evidence", "future evidence", "long evidence", "changed expiry", "changed schema"} {
		t.Run(fault, func(t *testing.T) {
			changed := wire
			switch fault {
			case "missing evidence":
				changed.EvidenceExpiresAt = nil
			case "future evidence":
				end := request.Now
				changed.EvidenceExpiresAt = &end
			case "long evidence":
				end := request.Now.Add(6 * time.Minute)
				changed.EvidenceExpiresAt = &end
			case "changed expiry":
				changed.ExpiresAt = changed.ExpiresAt.Add(time.Second)
			case "changed schema":
				changed.Schema = "ProvisioningPlanV3"
			}
			if _, err := Parse(rehashReview(t, changed)); err == nil {
				t.Fatal("rehashed window change admitted")
			}
		})
	}
}
func TestLegacyReviewKeepsItsOriginalExpiry(t *testing.T) {
	request, _ := requestFixture(t)
	plan, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	var wire planWire
	if json.Unmarshal(plan.JSON(), &wire) != nil {
		t.Fatal("fixture")
	}
	wire.Schema = "ProvisioningPlanV1"
	wire.ExpiresAt = *wire.EvidenceExpiresAt
	wire.EvidenceExpiresAt = nil
	raw := rehashReview(t, wire)
	legacy, err := Parse(raw)
	if err != nil {
		t.Fatal("legacy review refused", err)
	}
	review, err := legacy.Review(wire.ExpiresAt)
	if err != nil || review.Validity != "expired" || review.EvidenceValidity != "expired" || review.ApprovalReady {
		t.Fatal("legacy lifetime extended", err)
	}
	if string(raw) != string(legacy.JSON()) {
		t.Fatal("legacy bytes rewritten")
	}
}
