// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func TestCostMonthRequiresExactUTCCalendarDuration(t *testing.T) {
	for month, days := range map[string]int64{"2024-02": 29, "2100-02": 28, "2026-04": 30, "2026-01": 31} {
		n, err := costMonthSeconds(month)
		if err != nil || n != days*86400 {
			t.Fatal(month, n, err)
		}
	}
	for _, month := range []string{"", "2026-1", "2026-00", "2026-13", "2026-02-01", " 2026-02", "0000-01", "9999-12", "2026-02Z"} {
		if _, err := costMonthSeconds(month); err == nil {
			t.Fatal("invalid month", month)
		}
	}
	for _, pair := range [][2]string{{"", "2678400"}, {"2026-02", "2678400"}, {"2026-09", "60"}} {
		got := runCLI(t, Providers{}, fixedNow, "provision", "cost", "--plan", "/missing/plan", "--account", fixtureAccount, "--gcloud", "/nonexistent/gcloud", "--seconds", pair[1], "--cost-month", pair[0], "--json")
		if got.code != ExitUsage || got.stdout != "" {
			t.Fatal("month validation occurred after file/provider access", got)
		}
	}
}

func monthlyCostPlan(t *testing.T, enforce bool) provision.Plan {
	t.Helper()
	path := provisioningCLIManifest(t)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	document, err := config.DecodeManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	var manifest map[string]any
	if err := json.Unmarshal(document.JSON(), &manifest); err != nil {
		t.Fatal(err)
	}
	policy := manifest["spec"].(map[string]any)["policy"].(map[string]any)
	policy["enforceCostCeiling"] = enforce
	policy["costCeilingUSDPerMonth"] = json.Number("12.3456789")
	raw, err = json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	planPath := filepath.Join(t.TempDir(), "plan.json")
	got := runCLI(t, Providers{Provisioning: planningCLIObserver(t, false), BootImage: planningImageObserver{}, BootMetadata: planningMetadataObserver{}}, fixedNow, "provision", "plan", "--manifest", path, "--account", fixtureAccount, "--plan-out", planPath)
	if got.code != ExitOK {
		t.Fatal(got)
	}
	raw, err = os.ReadFile(planPath)
	if err != nil {
		t.Fatal(err)
	}
	p, err := provision.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func monthlyCostReceipt(t *testing.T, p provision.Plan, subtotal int64) []byte {
	t.Helper()
	review, err := p.Review(fixedNow)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{"planSha256": review.DocumentSHA256, "seconds": 2592000, "currency": "USD", "subtotalMicros": subtotal, "completeDeploymentEstimate": false, "validUntil": fixedNow.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestMonthlyCostComparisonNeverAdmitsIncompleteForecast(t *testing.T) {
	for _, enforce := range []bool{false, true} {
		p := monthlyCostPlan(t, enforce)
		for _, amount := range []int64{0, 12345677, 12345678, 12345679} {
			for _, asJSON := range []bool{false, true} {
				var out bytes.Buffer
				run := invocation{stdout: &out, environment: Environment{Now: func() time.Time { return fixedNow }}}
				code := run.writeMonthlyCostComparison(p, "2026-09", 2592000, monthlyCostReceipt(t, p, amount), asJSON, fixedNow)
				want := ExitOK
				if enforce && amount > 12345678 {
					want = ExitPreconditionFailed
				}
				if code != want {
					t.Fatal("incorrect enforcement", amount, enforce, code)
				}
				if asJSON {
					var result struct {
						Admission  string          `json:"spendingAdmission"`
						Complete   bool            `json:"completeDeploymentEstimate"`
						Ceiling    int64           `json:"proposedMonthlyCeilingMicros"`
						Subtotal   int64           `json:"subtotalMicros"`
						Comparison string          `json:"comparison"`
						Forecast   json.RawMessage `json:"forecast"`
					}
					if err := json.Unmarshal(out.Bytes(), &result); err != nil {
						t.Fatal(err)
					}
					if result.Admission != "not-established" || result.Complete || result.Ceiling != 12345678 || result.Subtotal != amount || len(result.Forecast) == 0 {
						t.Fatal(out.String())
					}
					if (result.Comparison == "exceeds-proposed-ceiling") != (amount > 12345678) {
						t.Fatal(out.String())
					}
				} else if !strings.Contains(out.String(), "not established") || !strings.Contains(out.String(), "proposed monthly ceiling") {
					t.Fatal(out.String())
				}
			}
		}
	}
}

func TestMonthlyCostComparisonRejectsStaleForeignOrIncompleteReceiptWithoutOutput(t *testing.T) {
	p := monthlyCostPlan(t, true)
	raw := monthlyCostReceipt(t, p, 1)
	for _, fault := range []string{"planSha256", "seconds", "currency", "subtotalMicros", "completeDeploymentEstimate", "validUntil", "negative", "complete", "expired", "rollback", "wrong-month"} {
		var data map[string]any
		if err := json.Unmarshal(raw, &data); err != nil {
			t.Fatal(err)
		}
		now, month := fixedNow, "2026-09"
		switch fault {
		case "negative":
			data["subtotalMicros"] = -1
		case "complete":
			data["completeDeploymentEstimate"] = true
		case "expired":
			now = fixedNow.Add(time.Minute)
		case "rollback":
			now = fixedNow.Add(-time.Nanosecond)
		case "wrong-month":
			month = "2026-10"
		default:
			delete(data, fault)
		}
		changed, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		run := invocation{stdout: &out, environment: Environment{Now: func() time.Time { return now }}}
		if code := run.writeMonthlyCostComparison(p, month, 2592000, changed, true, fixedNow); code == ExitOK || out.Len() != 0 {
			t.Fatal("partial/invalid output", fault, code, out.String())
		}
	}
}

func TestMonthlyCostComponentsRetainOriginalEvidenceAndRejectInvalidSums(t *testing.T) {
	primary := []byte(`{"planSha256":"same","seconds":2592000,"currency":"USD","subtotalMicros":100,"completeDeploymentEstimate":false,"validUntil":"2026-09-01T12:02:00Z"}`)
	nat := []byte(`{"planSha256":"same","cost":{"subtotalMicros":20,"usage":{"seconds":2592000}},"completeDeploymentEstimate":false,"validUntil":"2026-09-01T12:01:00Z"}`)
	extra := []byte(`{"planSha256":"same","seconds":2592000,"subtotalMicros":30,"completeDeploymentEstimate":false,"validUntil":"2026-09-01T12:00:30Z","marker":"original"}`)
	parts := map[string][]byte{"computeAndDisks": primary, "publicNAT": nat, "storage": extra, "monitoring": nil}
	raw, err := monthlyCostComponents(2592000, parts)
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Subtotal   int64                      `json:"subtotalMicros"`
		Until      string                     `json:"validUntil"`
		Components map[string]json.RawMessage `json:"components"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	if result.Subtotal != 150 || result.Until != "2026-09-01T12:00:30Z" || len(result.Components) != 3 || !bytes.Equal(result.Components["storage"], extra) {
		t.Fatal(string(raw))
	}
	for _, bad := range []string{
		`{"planSha256":"other","seconds":2592000,"subtotalMicros":1,"completeDeploymentEstimate":false,"validUntil":"2026-09-01T12:00:30Z"}`,
		`{"planSha256":"same","seconds":2592000,"subtotalMicros":-1,"completeDeploymentEstimate":false,"validUntil":"2026-09-01T12:00:30Z"}`,
		`{"planSha256":"same","seconds":2592000,"subtotalMicros":9223372036854775807,"completeDeploymentEstimate":false,"validUntil":"2026-09-01T12:00:30Z"}`,
		`{"planSha256":"same","seconds":2592000,"completeDeploymentEstimate":false,"validUntil":"2026-09-01T12:00:30Z"}`,
		`{}`, `null`,
	} {
		parts["storage"] = []byte(bad)
		if raw, err := monthlyCostComponents(2592000, parts); err == nil || raw != nil {
			t.Fatal("invalid component admitted", bad)
		}
	}
	delete(parts, "computeAndDisks")
	if _, err := monthlyCostComponents(2592000, parts); err == nil {
		t.Fatal("missing primary")
	}
}

func TestMonthlyComponentsRequireEveryOriginalInterval(t *testing.T) {
	base := map[string]any{"planSha256": "same", "seconds": int64(2592000), "currency": "USD", "subtotalMicros": int64(100), "completeDeploymentEstimate": false, "validUntil": "2026-09-01T12:02:00Z"}
	encode := func(v any) []byte {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	primary := encode(base)
	paths := map[string][]string{
		"computeAndDisks": {"seconds"}, "storage": {"seconds"}, "backupCopy": {"seconds"},
		"premiumInternet": {"seconds"}, "restoreCapacity": {"seconds"},
		"protectionServices": {"usage", "seconds"}, "monitoring": {"usage", "seconds"},
		"auditArchive": {"usage", "seconds"}, "networkLogs": {"usage", "seconds"},
		"computeTransfer": {"forecast", "seconds"}, "publicNAT": {"cost", "usage", "seconds"},
	}
	for name, path := range paths {
		t.Run(name, func(t *testing.T) {
			for _, duration := range []any{int64(2592000), int64(60), int64(2678400), int64(0), int64(-1), nil, "2592000", 2592000.5} {
				part := map[string]any{}
				for key, value := range base {
					part[key] = value
				}
				at := part
				for _, key := range path[:len(path)-1] {
					next := map[string]any{}
					at[key] = next
					at = next
				}
				at["seconds"] = duration
				if name == "publicNAT" {
					part["cost"].(map[string]any)["subtotalMicros"] = int64(20)
				}
				parts := map[string][]byte{"computeAndDisks": primary, name: encode(part)}
				got, err := monthlyCostComponents(2592000, parts)
				valid := duration == int64(2592000)
				if (err == nil) != valid || (!valid && got != nil) {
					t.Fatal("duration mismatch admitted", duration, err)
				}
				delete(at, "seconds")
				parts[name] = encode(part)
				if got, err := monthlyCostComponents(2592000, parts); err == nil || got != nil {
					t.Fatal("missing original duration admitted")
				}
			}
		})
	}
	for _, raw := range [][]byte{nil, primary} {
		if got, err := monthlyCostComponents(2592000, map[string][]byte{"computeAndDisks": primary, "unrecognized": raw}); err == nil || got != nil {
			t.Fatal("unknown component admitted")
		}
	}
}
