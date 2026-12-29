// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

func costMonthSeconds(month string) (int64, error) {
	start, err := time.Parse("2006-01", month)
	if err != nil || len(month) != 7 || start.Year() < 1 || start.Format("2006-01") != month {
		return 0, errors.New("cost month must be YYYY-MM")
	}
	end := start.AddDate(0, 1, 0)
	if end.Year() > 9999 {
		return 0, errors.New("cost month outside supported range")
	}
	return int64(end.Sub(start) / time.Second), nil
}

// Only freshly generated internal receipts enter this display boundary. A
// manifest ceiling is still a proposal, never an approved control-store policy.
// A partial estimate can reject an over-ceiling proposal but cannot admit one.
func (run *invocation) writeMonthlyCostComparison(plan provision.Plan, month string, seconds int64, raw []byte, asJSON bool, notBefore time.Time) int {
	expected, err := costMonthSeconds(month)
	if err != nil || expected != seconds {
		return ExitUsage
	}
	at, err := run.costTime(notBefore)
	if err != nil {
		return ExitStalePlan
	}
	review, err := plan.Review(at)
	if err != nil || review.Validity != "current" {
		return ExitStalePlan
	}
	var receipt struct {
		Plan     string    `json:"planSha256"`
		Seconds  int64     `json:"seconds"`
		Currency string    `json:"currency"`
		Subtotal *int64    `json:"subtotalMicros"`
		Complete *bool     `json:"completeDeploymentEstimate"`
		Until    time.Time `json:"validUntil"`
	}
	if json.Unmarshal(raw, &receipt) != nil || receipt.Plan != review.DocumentSHA256 || receipt.Seconds != seconds || receipt.Currency != "USD" || receipt.Subtotal == nil || *receipt.Subtotal < 0 || receipt.Complete == nil || *receipt.Complete {
		return ExitError
	}
	if receipt.Until.IsZero() || !at.Before(receipt.Until) {
		return ExitStalePlan
	}
	comparison, result := "not-above-proposed-ceiling-incomplete", ExitOK
	if *receipt.Subtotal > review.MonthlyCostCeilingMicros {
		comparison = "exceeds-proposed-ceiling"
		if review.EnforceCostCeiling {
			result = ExitPreconditionFailed
		}
	}
	if asJSON {
		if code := run.writeJSON(struct {
			Schema     string          `json:"schema"`
			Plan       string          `json:"planSha256"`
			Month      string          `json:"durationMonthUTC"`
			Seconds    int64           `json:"seconds"`
			Currency   string          `json:"currency"`
			Subtotal   int64           `json:"subtotalMicros"`
			Ceiling    int64           `json:"proposedMonthlyCeilingMicros"`
			Enforce    bool            `json:"enforceCostCeiling"`
			Comparison string          `json:"comparison"`
			Admission  string          `json:"spendingAdmission"`
			Complete   bool            `json:"completeDeploymentEstimate"`
			Until      time.Time       `json:"validUntil"`
			Forecast   json.RawMessage `json:"forecast"`
		}{"ProvisioningMonthlyCostReviewV1", review.DocumentSHA256, month, seconds, "USD", *receipt.Subtotal, review.MonthlyCostCeilingMicros, review.EnforceCostCeiling, comparison, "not-established", false, receipt.Until, raw}); code != ExitOK {
			return code
		}
	} else {
		run.outputf("Forecast subtotal: USD %d.%06d for %s (%d seconds); proposed monthly ceiling: USD %d.%06d.", *receipt.Subtotal/1000000, *receipt.Subtotal%1000000, month, seconds, review.MonthlyCostCeilingMicros/1000000, review.MonthlyCostCeilingMicros%1000000)
		run.outputf("Comparison: %s; enforceCostCeiling=%t. Incomplete forecast; monthly spending compliance and apply authorization are not established. The calendar month defines duration only; current list prices are not a historical bill or a guaranteed future rate.", comparison, review.EnforceCostCeiling)
	}
	return result
}

// Combine original opaque-provider receipts before any display redaction. No
// saved or sanitized display document is used as spending evidence.
type provisioningCostTotal struct {
	Plan       string
	Subtotal   int64
	Until      time.Time
	Components map[string]json.RawMessage
}

func sumProvisioningCostComponents(seconds int64, parts map[string][]byte) (provisioningCostTotal, error) {
	fail := func() (provisioningCostTotal, error) {
		return provisioningCostTotal{}, errors.New("invalid deployment cost components")
	}
	if seconds < 60 || len(parts["computeAndDisks"]) == 0 {
		return fail()
	}
	var plan string
	var total int64
	var until time.Time
	components := map[string]json.RawMessage{}
	for name, raw := range parts {
		path, known := monthlyComponentDurationPath(name)
		if !known {
			return fail()
		}
		if len(raw) == 0 {
			continue
		}
		if !monthlyComponentMatchesDuration(raw, path, seconds) {
			return fail()
		}
		var part struct {
			Plan     string    `json:"planSha256"`
			Subtotal *int64    `json:"subtotalMicros"`
			Complete *bool     `json:"completeDeploymentEstimate"`
			Until    time.Time `json:"validUntil"`
			Cost     struct {
				Subtotal *int64 `json:"subtotalMicros"`
			} `json:"cost"`
		}
		if json.Unmarshal(raw, &part) != nil || part.Plan == "" || part.Until.IsZero() || part.Complete == nil || *part.Complete {
			return fail()
		}
		if plan == "" {
			plan = part.Plan
		}
		if part.Plan != plan {
			return fail()
		}
		amount := part.Subtotal
		if name == "publicNAT" {
			amount = part.Cost.Subtotal
		}
		if amount == nil || *amount < 0 || total > math.MaxInt64-*amount {
			return fail()
		}
		total += *amount
		if until.IsZero() || part.Until.Before(until) {
			until = part.Until
		}
		components[name] = raw
	}
	return provisioningCostTotal{plan, total, until, components}, nil
}

func monthlyCostComponents(seconds int64, parts map[string][]byte) ([]byte, error) {
	total, err := sumProvisioningCostComponents(seconds, parts)
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		Schema     string                     `json:"schema"`
		Plan       string                     `json:"planSha256"`
		Seconds    int64                      `json:"seconds"`
		Currency   string                     `json:"currency"`
		Subtotal   int64                      `json:"subtotalMicros"`
		Complete   bool                       `json:"completeDeploymentEstimate"`
		Until      time.Time                  `json:"validUntil"`
		Components map[string]json.RawMessage `json:"components"`
	}{"MonthlyComponentForecastV1", total.Plan, seconds, "USD", total.Subtotal, false, total.Until, total.Components})
}

// Each provider receipt places its interval in its own schema. Do not search
// recursively or fall back to an unrelated top-level duration: restore usage,
// for example, also contains shorter per-run lifetimes.
func monthlyComponentDurationPath(name string) ([]string, bool) {
	switch name {
	case "computeAndDisks", "storage", "backupCopy", "premiumInternet", "restoreCapacity":
		return []string{"seconds"}, true
	case "protectionServices", "monitoring", "auditArchive", "networkLogs":
		return []string{"usage", "seconds"}, true
	case "computeTransfer":
		return []string{"forecast", "seconds"}, true
	case "publicNAT":
		return []string{"cost", "usage", "seconds"}, true
	default:
		return nil, false
	}
}

func monthlyComponentMatchesDuration(raw []byte, path []string, seconds int64) bool {
	for _, key := range path {
		var object map[string]json.RawMessage
		if json.Unmarshal(raw, &object) != nil || len(object[key]) == 0 {
			return false
		}
		raw = object[key]
	}
	var value int64
	return json.Unmarshal(raw, &value) == nil && value == seconds
}
