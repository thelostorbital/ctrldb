// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

// ReviewApproval compares original current provider results with an approved
// proposal. Saved receipts supply assumptions and a ceiling, never fresh prices
// or mutation authority. The original quote may expire after consent; the fixed
// approval window must remain current. Complete execution admission is separate.
func (parts DeploymentCostComponents) ReviewApproval(a control.DeploymentApproval, seconds int64, at time.Time) ([]byte, error) {
	fail := func() ([]byte, error) { return nil, catalogReadError(ReadFailureInvalid) }
	if !a.ValidAt(at) || a.CostReviewSHA256() == "" {
		return fail()
	}
	// Approval construction/import already validated this exact plan. The
	// accessor checks its sealed consent binding; current approval and provider
	// prices are still checked here on every review.
	p, err := a.ReviewedPlan()
	if err != nil {
		return fail()
	}
	fresh, err := parts.Review(p, seconds, at)
	if err != nil {
		return fail()
	}
	if !matchingApprovedCost(a.CostReviewJSON(), fresh) {
		return fail()
	}
	r, err := p.Review(at)
	if err != nil {
		return fail()
	}
	var current struct {
		SubtotalMicros int64
		ValidUntil     time.Time
	}
	if json.Unmarshal(fresh, &current) != nil || (r.EnforceCostCeiling && current.SubtotalMicros > r.MonthlyCostCeilingMicros) {
		return fail()
	}
	return json.Marshal(struct {
		Schema             string          `json:"schema"`
		ApprovalSHA256     string          `json:"approvalSha256"`
		ApprovedCostSHA256 string          `json:"approvedCostSha256"`
		AssumptionsMatch   bool            `json:"assumptionsMatch"`
		ExecutionAdmission string          `json:"executionAdmission"`
		Forecast           json.RawMessage `json:"forecast"`
	}{"DeploymentCostApprovalReviewV1", a.Scope().EnvelopeSHA256, a.CostReviewSHA256(), true, "not-established", fresh})
}

// Compare only the explicitly enumerated workload inputs. Provider quotes,
// observation timestamps and unrelated inventory revisions may change. Unknown
// component groups fail closed; adding one requires an explicit input mapping.
func matchingApprovedCost(approved, current []byte) bool {
	type component struct {
		Name    string
		Receipt json.RawMessage
	}
	type forecast struct {
		PlanSHA256, ProjectNumber, Currency string
		Seconds, SubtotalMicros             int64
		Components                          []component
	}
	var old, next forecast
	if json.Unmarshal(approved, &old) != nil || json.Unmarshal(current, &next) != nil || old.PlanSHA256 != next.PlanSHA256 || old.ProjectNumber != next.ProjectNumber || old.Currency != next.Currency || old.Seconds != next.Seconds || next.SubtotalMicros > old.SubtotalMicros || len(old.Components) != 11 || len(next.Components) != 11 {
		return false
	}
	for i, c := range next.Components {
		if old.Components[i].Name != c.Name {
			return false
		}
		a, ok := costReceiptAssumptions(c.Name, old.Components[i].Receipt)
		if !ok {
			return false
		}
		b, ok := costReceiptAssumptions(c.Name, c.Receipt)
		if !ok || !bytes.Equal(a, b) {
			return false
		}
	}
	return true
}

func costReceiptAssumptions(name string, raw []byte) ([]byte, bool) {
	var value map[string]json.RawMessage
	if json.Unmarshal(raw, &value) != nil {
		return nil, false
	}
	keys := []string{"schema", "planSha256", "scope", "completeDeploymentEstimate"}
	switch name {
	case "computeAndDisks":
		keys = append(keys, "currency", "seconds")
	case "storage":
		keys = append(keys, "currency", "seconds", "forecast", "backupGrowthForecast")
	case "backupCopy":
		keys = append(keys, "currency", "seconds", "transferredBytes", "sourceBucket", "destinationBucket")
	case "premiumInternet":
		keys = append(keys, "currency", "seconds", "outboundBytes", "sourceRegion", "estimateBasis")
	case "restoreCapacity":
		keys = append(keys, "currency", "seconds", "usage", "zone", "profile")
	case "protectionServices":
		keys = append(keys, "currency", "usage", "initialEscrowCoverage")
	case "monitoring", "auditArchive", "networkLogs":
		keys = append(keys, "currency", "usage")
	case "computeTransfer":
		keys = append(keys, "currency", "forecast")
	case "publicNAT":
		keys = append(keys, "usageBasis", "routerRequest")
	default:
		return nil, false
	}
	selected := map[string]json.RawMessage{}
	for _, key := range keys {
		v, ok := value[key]
		if !ok || bytes.Equal(v, []byte("null")) {
			return nil, false
		}
		selected[key] = v
	}
	if name == "publicNAT" {
		var cost map[string]json.RawMessage
		if json.Unmarshal(value["cost"], &cost) != nil || len(cost["usage"]) == 0 || len(cost["currency"]) == 0 {
			return nil, false
		}
		selected["usage"], selected["currency"] = cost["usage"], cost["currency"]
	}
	if name == "computeAndDisks" {
		var rows []struct {
			ResourceID string `json:"resourceId"`
			Cost       struct {
				Usage json.RawMessage `json:"usage"`
			} `json:"cost"`
		}
		if json.Unmarshal(value["components"], &rows) != nil || len(rows) != 4 {
			return nil, false
		}
		for _, r := range rows {
			if r.ResourceID == "" || len(r.Cost.Usage) == 0 {
				return nil, false
			}
		}
		selected["components"], _ = json.Marshal(rows)
	}
	// Normalize object key order while preserving exact integer quantities.
	encoded, err := json.Marshal(selected)
	if err != nil {
		return nil, false
	}
	var normalized any
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.UseNumber()
	if decoder.Decode(&normalized) != nil {
		return nil, false
	}
	encoded, err = json.Marshal(normalized)
	return encoded, err == nil
}
