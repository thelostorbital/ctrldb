// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

func TestDeploymentCostApprovalRequiresCurrentOriginalPrices(t *testing.T) {
	p, parts, _, at := deploymentCostPartsFixture(t, 2592000)
	raw, err := parts.Review(p, 2592000, at)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := p.Review(at)
	h := sha256.Sum256(raw)
	a, err := control.PrepareDeploymentCostApproval(p, "op-1111111111111111", r.Account, r.Project, r.DocumentSHA256, raw, hex.EncodeToString(h[:]), at)
	if err != nil {
		t.Fatal(err)
	}
	report, err := parts.ReviewApproval(a, 2592000, at)
	if err != nil || !bytes.Contains(report, []byte(`"assumptionsMatch":true`)) || !bytes.Contains(report, []byte(`"executionAdmission":"not-established"`)) {
		t.Fatal("matching original costs rejected", err)
	}
	if _, err := parts.ReviewApproval(a, 2592000, at.Add(time.Hour)); err == nil {
		t.Fatal("expired authority accepted")
	}
	if _, err := (DeploymentCostComponents{}).ReviewApproval(a, 2592000, at); err == nil {
		t.Fatal("saved approval minted provider prices")
	}
	if _, err := parts.ReviewApproval(a, 3600, at); err == nil {
		t.Fatal("different duration accepted")
	}
}

func TestDeploymentCostApprovalImportedConsentKeepsFreshnessBoundaries(t *testing.T) {
	p, parts, _, at := deploymentCostPartsFixture(t, 2592000)
	raw, err := parts.Review(p, 2592000, at)
	if err != nil {
		t.Fatal(err)
	}
	r, err := p.Review(at)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(raw)
	original, err := control.PrepareDeploymentCostApproval(p, "op-1111111111111111", r.Account, r.Project, r.DocumentSHA256, raw, hex.EncodeToString(h[:]), at)
	if err != nil {
		t.Fatal(err)
	}
	imported, err := control.ParseDeploymentApproval(original.JSON())
	if err != nil {
		t.Fatal(err)
	}
	want, err := parts.ReviewApproval(original, 2592000, at)
	if err != nil {
		t.Fatal(err)
	}
	exposed := imported.PlanJSON()
	exposed[0] = '!'
	got, err := parts.ReviewApproval(imported, 2592000, at)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("imported approval changed exact cost review", err)
	}
	for _, when := range []time.Time{time.Time{}, at.Add(-time.Nanosecond), imported.ValidUntil()} {
		if got, err := parts.ReviewApproval(imported, 2592000, when); err == nil || len(got) != 0 {
			t.Fatal("earlier successful review extended consent", when, err)
		}
	}
	if got, err := (DeploymentCostComponents{}).ReviewApproval(imported, 2592000, at); err == nil || len(got) != 0 {
		t.Fatal("imported consent minted current prices")
	}
}

func TestDeploymentCostComparisonRejectsChangedAssumptionsAndHigherTotal(t *testing.T) {
	p, parts, _, at := deploymentCostPartsFixture(t)
	raw, err := parts.Review(p, 3600, at)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"none", "old-quotes", "higher-total", "project", "quantity", "missing-input", "unknown-group"} {
		t.Run(fault, func(t *testing.T) {
			var v map[string]json.RawMessage
			if json.Unmarshal(raw, &v) != nil {
				t.Fatal("fixture")
			}
			var rows []map[string]json.RawMessage
			_ = json.Unmarshal(v["Components"], &rows)
			switch fault {
			case "old-quotes":
				v["ObservedAt"] = json.RawMessage(`"2000-01-01T00:00:00Z"`)
				v["ValidUntil"] = v["ObservedAt"]
			case "higher-total":
				v["SubtotalMicros"] = json.RawMessage(`0`) // prior approval below fresh price
			case "project":
				v["ProjectNumber"] = json.RawMessage(`"987654321"`)
			case "quantity", "missing-input":
				var receipt map[string]json.RawMessage
				_ = json.Unmarshal(rows[1]["Receipt"], &receipt)
				if fault == "quantity" {
					receipt["forecast"] = json.RawMessage(`{}`)
				} else {
					delete(receipt, "forecast")
				}
				rows[1]["Receipt"], _ = json.Marshal(receipt)
			case "unknown-group":
				rows[0]["Name"] = json.RawMessage(`"new-group"`)
			}
			v["Components"], _ = json.Marshal(rows)
			old, _ := json.Marshal(v)
			want := fault == "none" || fault == "old-quotes"
			if matchingApprovedCost(old, raw) != want {
				t.Fatal("comparison", fault)
			}
		})
	}
	// Each group must bind its inputs, independent of price and receipt timestamps.
	var wire struct {
		Components []struct {
			Name    string
			Receipt json.RawMessage
		}
	}
	_ = json.Unmarshal(raw, &wire)
	for _, row := range wire.Components {
		if _, ok := costReceiptAssumptions(row.Name, row.Receipt); !ok {
			t.Fatal("unmapped group", row.Name)
		}
	}
}
