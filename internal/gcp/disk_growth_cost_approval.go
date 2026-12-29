// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/control"
	"time"
)

// The saved documents establish only what was approved. Current pricing must
// be a fresh original in-process result. This comparison grants no mutation
// capability and does not establish recovery, ownership or workload coverage.
func compareDiskGrowthApprovedCost(source *diskGrowthSource, approval control.DeploymentApproval, savedMonthly, savedIncrement []byte, current diskGrowthMonthlyCost, now time.Time) ([]byte, error) {
	fail := func() ([]byte, error) { return nil, catalogReadError(ReadFailureInvalid) }
	if source == nil || !source.unchanged() || !approval.ValidAt(now) || len(savedMonthly) == 0 || len(savedMonthly) > control.MaxEnvelopeBytes || len(savedIncrement) == 0 || len(savedIncrement) > control.MaxEnvelopeBytes {
		return fail()
	}
	r, err := approval.ReviewedDiskGrowth()
	if err != nil || r.ApplyOperationID != source.approval.Scope().OperationID || r.ApplyApprovalSHA256 != source.approval.Scope().EnvelopeSHA256 || !bytes.Equal(r.ApplyPlan, source.plan.JSON()) || r.ProjectNumber != source.number || r.Account != source.inputs.Account || r.Project != source.inputs.Project || backupHash(savedMonthly) != r.Cost.CurrentForecastSHA256 || backupHash(savedIncrement) != r.Cost.IncrementForecastSHA256 {
		return fail()
	}
	fresh, err := prepareDiskGrowthCostReview(source, current, r.OldSizeGiB, r.NewSizeGiB, now)
	if err != nil {
		return fail()
	}
	var old, next diskGrowthMonthlyWire
	var increment diskGrowthIncrementWire
	if decodeVersionJSON(savedMonthly, &old) != nil || decodeVersionJSON(current.JSON(), &next) != nil || decodeVersionJSON(savedIncrement, &increment) != nil {
		return fail()
	}
	canonical, err := json.Marshal(old)
	if err != nil || !bytes.Equal(canonical, savedMonthly) {
		return fail()
	}
	canonical, err = json.Marshal(increment)
	if err != nil || !bytes.Equal(canonical, savedIncrement) {
		return fail()
	}
	if old.Schema != next.Schema || old.SourceSHA256 != next.SourceSHA256 || old.ApplyOperationID != next.ApplyOperationID || old.ApplyApprovalSHA256 != next.ApplyApprovalSHA256 || old.ProjectNumber != next.ProjectNumber || old.Currency != next.Currency || old.Month != next.Month || old.CurrentDataGiB != r.OldSizeGiB || old.NewDataGiB != r.NewSizeGiB || !bytes.Equal(old.Workload, next.Workload) || old.CompleteWorkloadCoverage || len(old.RetainedStorage) == 0 || len(next.RetainedStorage) == 0 || len(old.SecretInventory) == 0 || len(next.SecretInventory) == 0 || len(old.NATInventory) == 0 || len(next.NATInventory) == 0 || len(old.Components) != 11 || len(next.Components) != 11 {
		return fail()
	}
	if old.Month != r.Cost.Month || old.BaselineMicros != r.Cost.CurrentMonthlyMicros || old.IncrementMicros != r.Cost.IncrementMonthlyMicros || old.TotalMicros != r.Cost.TotalMonthlyMicros || old.ObservedAt != r.Cost.ObservedAt || old.ValidUntil.Before(r.Cost.ValidUntil) {
		return fail()
	}
	if increment.Schema != "DiskGrowthIncrementForecastV1" || increment.SourceSHA256 != old.SourceSHA256 || increment.MonthlyForecastSHA256 != r.Cost.CurrentForecastSHA256 || increment.ApplyOperationID != old.ApplyOperationID || increment.ProjectNumber != old.ProjectNumber || increment.Currency != "USD" || increment.Month != old.Month || increment.Seconds != r.Cost.Seconds || increment.CurrentDataGiB != r.OldSizeGiB || increment.NewDataGiB != r.NewSizeGiB || increment.IncrementMicros != r.Cost.IncrementMonthlyMicros || !bytes.Equal(increment.Quote, old.Increment) || increment.ObservedAt != r.Cost.ObservedAt || increment.ValidUntil != r.Cost.ValidUntil {
		return fail()
	}
	for i, p := range next.Components {
		if p.Name != old.Components[i].Name {
			return fail()
		}
	}
	if fresh.cost.CurrentMonthlyMicros > r.Cost.CurrentMonthlyMicros || fresh.cost.IncrementMonthlyMicros > r.Cost.IncrementMonthlyMicros || fresh.cost.TotalMonthlyMicros > r.Cost.TotalMonthlyMicros {
		return fail()
	}
	until := fresh.cost.ValidUntil
	if approval.ValidUntil().Before(until) {
		until = approval.ValidUntil()
	}
	result, err := json.Marshal(struct {
		Schema, ApprovalSHA256, ApprovedMonthlySHA256, ApprovedIncrementSHA256 string
		AssumptionsMatch                                                       bool
		ExecutionAdmission                                                     string
		Current                                                                json.RawMessage
		ObservedAt, ValidUntil                                                 time.Time
	}{"DiskGrowthCostApprovalComparisonV1", approval.Scope().EnvelopeSHA256, r.Cost.CurrentForecastSHA256, r.Cost.IncrementForecastSHA256, true, "not-established", current.JSON(), now, until})
	if err != nil || !source.unchanged() {
		return fail()
	}
	return result, nil
}
