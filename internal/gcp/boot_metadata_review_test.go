// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestBootMetadataReviewIsScopeBoundAndNotLiveEvidence(t *testing.T) {
	now := time.Date(2026, 9, 20, 0, 0, 0, 0, time.UTC)
	evidence := BootMetadataEvidence{"operator@example.invalid", "example-project", "us-central1-a", now, now.Add(bootMetadataEvidenceLifetime), strings.Repeat("a", 64)}
	raw := evidence.JSON()
	until, err := InspectBootMetadataDocument(raw, evidence.account, evidence.project, evidence.zone, now)
	if err != nil || !until.Equal(evidence.validUntil) {
		t.Fatal(err)
	}
	for _, mode := range []string{"scope", "expired", "future", "too long", "digest", "unknown", "duplicate", "noncanonical"} {
		t.Run(mode, func(t *testing.T) {
			var w bootMetadataReview
			if json.Unmarshal(raw, &w) != nil {
				t.Fatal("fixture")
			}
			at := now
			switch mode {
			case "scope":
				w.Zone = "us-central1-b"
			case "expired":
				at = w.ValidUntil
			case "future":
				at = now.Add(-time.Second)
			case "too long":
				w.ValidUntil = w.ValidUntil.Add(time.Second)
			case "digest":
				w.SHA256 = "unknown"
			}
			b, _ := json.Marshal(w)
			switch mode {
			case "unknown":
				b = append(b[:len(b)-1], []byte(`,"extra":true}`)...)
			case "duplicate":
				b = append(b[:len(b)-1], []byte(`,"schema":"BootMetadataReviewV1"}`)...)
			case "noncanonical":
				b = append([]byte(" "), b...)
			}
			if _, err := InspectBootMetadataDocument(b, evidence.account, evidence.project, evidence.zone, at); err == nil {
				t.Fatal("bad review accepted")
			}
		})
	}
	if (BootMetadataEvidence{}).JSON() != nil {
		t.Fatal("zero evidence serialized")
	}
	raw[0] = '!'
	if evidence.JSON()[0] != '{' {
		t.Fatal("mutable receipt")
	}
}
