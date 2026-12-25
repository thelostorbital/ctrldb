// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/bootreview"
)

func metadataReviewFixture(t *testing.T, r Request, until time.Time) []byte {
	t.Helper()
	data, err := json.Marshal(struct {
		Schema     string    `json:"schema"`
		Account    string    `json:"account"`
		Project    string    `json:"project"`
		Zone       string    `json:"zone"`
		SHA256     string    `json:"sha256"`
		ObservedAt time.Time `json:"observedAt"`
		ValidUntil time.Time `json:"validUntil"`
	}{"BootMetadataReviewV1", r.Account, r.Configuration.Project(), r.Configuration.Zone(), strings.Repeat("a", 64), r.Now, until})
	if err != nil {
		t.Fatal(err)
	}
	return data
}
func TestDeploymentPlanBindsInheritedMetadataAndShorterExpiry(t *testing.T) {
	request, _ := requestFixture(t)
	until := request.Now.Add(20 * time.Second)
	request.BootMetadata = metadataReviewFixture(t, request, until)
	plan, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	var wire planWire
	if err := json.Unmarshal(plan.JSON(), &wire); err != nil {
		t.Fatal(err)
	}
	if wire.EvidenceExpiresAt == nil || !wire.EvidenceExpiresAt.Equal(until) || !wire.ExpiresAt.Equal(request.Now.Add(request.Configuration.PlanValidity())) || string(wire.BootMetadata) != string(request.BootMetadata) {
		t.Fatal("metadata receipt/expiry lost")
	}
	if _, err := Parse(plan.JSON()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(wire.Blockers, " "), "inherited boot metadata") {
		t.Fatal("present receipt reported missing")
	}
	original := wire.DocumentSHA256
	request.BootMetadata = []byte(strings.Replace(string(request.BootMetadata), strings.Repeat("a", 64), strings.Repeat("b", 64), 1))
	changed, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	var updated planWire
	if err := json.Unmarshal(changed.JSON(), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.DocumentSHA256 == original {
		t.Fatal("metadata revision did not change review hash")
	}
	for _, mode := range []string{"foreign scope", "expired", "future", "too long"} {
		t.Run(mode, func(t *testing.T) {
			r, _ := requestFixture(t)
			r.BootMetadata = metadataReviewFixture(t, r, r.Now.Add(time.Minute))
			switch mode {
			case "foreign scope":
				r.BootMetadata = []byte(strings.Replace(string(r.BootMetadata), r.Configuration.Zone(), "us-central1-b", 1))
			case "expired":
				r.Now = r.Now.Add(time.Minute)
			case "future":
				r.Now = r.Now.Add(-time.Second)
			case "too long":
				r.BootMetadata = metadataReviewFixture(t, r, r.Now.Add(bootreview.MaxMetadataEvidenceLifetime+time.Second))
			}
			if _, err := Compile(r); err == nil {
				t.Fatal("invalid metadata bound")
			}
		})
	}
}
