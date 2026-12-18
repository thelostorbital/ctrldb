// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

var errVMMaintenanceCostApproval = errors.New("VM maintenance cost needs unchanged approved assumptions and current priced ceilings")

type approvedMaintenanceWorkload struct {
	running  originalMaintenanceRunningWire
	retained originalMaintenanceRetainedWire
	monthly  diskGrowthMonthlyWire
	workload growthMonthlyWorkload
}

// The saved receipts are consent material, never fresh quotes. Parse the
// workload from the approved running receipt so no new caller input can swap
// its priced assumptions before the current catalog and inventory reads.
func originalMaintenanceApprovedWorkload(h *originalVMMaintenanceHistory, approval control.DeploymentApproval, runningRaw, retainedRaw []byte, now time.Time) (approvedMaintenanceWorkload, error) {
	fail := func() (approvedMaintenanceWorkload, error) {
		return approvedMaintenanceWorkload{}, errVMMaintenanceCostApproval
	}
	if h == nil || !h.current(now) || !approval.ValidAt(now) || len(runningRaw) == 0 || len(runningRaw) > 1<<20 ||
		len(retainedRaw) == 0 || len(retainedRaw) > 1<<20 {
		return fail()
	}
	review, err := approval.ReviewedVMMaintenance()
	if err != nil || backupHash(approval.PlanJSON()) != h.digest || backupHash(runningRaw) != review.Cost.RunningForecastSHA256 ||
		backupHash(retainedRaw) != review.Cost.RetainedForecastSHA256 {
		return fail()
	}
	var result approvedMaintenanceWorkload
	if decodeVersionJSON(runningRaw, &result.running) != nil || decodeVersionJSON(retainedRaw, &result.retained) != nil ||
		decodeVersionJSON(result.running.ModeledMonthly, &result.monthly) != nil {
		return fail()
	}
	for _, pair := range []struct {
		value any
		raw   []byte
	}{{result.running, runningRaw}, {result.retained, retainedRaw}, {result.monthly, result.running.ModeledMonthly}} {
		canonical, err := json.Marshal(pair.value)
		if err != nil || !bytes.Equal(canonical, pair.raw) {
			return fail()
		}
	}
	r, t, m := result.running, result.retained, result.monthly
	s := h.basis.source
	if r.Schema != "OriginalVMMaintenanceRunningForecastV1" || t.Schema != "OriginalVMMaintenanceRetainedForecastV1" ||
		m.Schema != "DiskGrowthMonthlyCostV1" || r.SourceSHA256 != h.basis.sourceSHA || t.SourceSHA256 != h.basis.sourceSHA ||
		m.SourceSHA256 != h.basis.sourceSHA || r.RecoverySHA256 != h.basis.recovery.digest ||
		r.ProjectNumber != s.number || t.ProjectNumber != s.number || m.ProjectNumber != s.number ||
		m.ApplyOperationID != review.ApplyOperationID || m.ApplyApprovalSHA256 != review.ApplyApprovalSHA256 ||
		m.Currency != "USD" || !r.Month.Equal(review.Cost.Month) || !t.Month.Equal(review.Cost.Month) ||
		!m.Month.Equal(review.Cost.Month) || r.Seconds != review.Cost.Seconds || t.Seconds != review.Cost.Seconds ||
		r.DataGiB != review.DataSizeGiB || m.CurrentDataGiB != review.DataSizeGiB || m.NewDataGiB != review.DataSizeGiB+1 ||
		r.MonthlyMicros != review.Cost.RunningMonthlyMicros || m.BaselineMicros != r.MonthlyMicros ||
		t.RunningForecastSHA256 != review.Cost.RunningForecastSHA256 || t.RunningMonthlyMicros != r.MonthlyMicros ||
		t.RetainedMonthlyMicros != review.Cost.RetainedMonthlyMicros || t.ExcludedComputeMicros <= 0 ||
		t.RetainedMonthlyMicros != t.RunningMonthlyMicros-t.ExcludedComputeMicros || len(t.ExcludedCompute) != 2 ||
		!r.ObservedAt.Equal(review.Cost.ObservedAt) || !t.ObservedAt.Equal(review.Cost.ObservedAt) ||
		!m.ObservedAt.Equal(review.Cost.ObservedAt) || !r.ValidUntil.Equal(review.Cost.ValidUntil) ||
		!t.ValidUntil.Equal(review.Cost.ValidUntil) || m.ValidUntil.Before(r.ValidUntil) ||
		r.CompleteWorkloadCoverage || t.CompleteWorkloadCoverage || m.CompleteWorkloadCoverage ||
		len(m.Components) != 11 || len(m.RetainedStorage) == 0 || len(m.SecretInventory) == 0 || len(m.NATInventory) == 0 {
		return fail()
	}
	var subtotal int64
	for i, name := range []string{"computeAndDisks", "storage", "backupCopy", "premiumInternet", "restoreCapacity", "protectionServices", "monitoring", "auditArchive", "networkLogs", "computeTransfer", "publicNAT"} {
		item := m.Components[i]
		if item.Name != name || item.Micros < 0 || subtotal > math.MaxInt64-item.Micros || len(item.Receipt) == 0 {
			return fail()
		}
		subtotal += item.Micros
	}
	if subtotal != m.BaselineMicros || m.IncrementMicros <= 0 || m.BaselineMicros > math.MaxInt64-m.IncrementMicros ||
		m.TotalMicros != m.BaselineMicros+m.IncrementMicros {
		return fail()
	}
	var infra struct {
		Schema, SourceSHA256, ProjectNumber string
		CurrentMicros                       int64
		Current                             []struct {
			ResourceID string
			Receipt    json.RawMessage
		}
	}
	var fields map[string]json.RawMessage
	if decodeVersionJSON(m.Components[0].Receipt, &fields) != nil || json.Unmarshal(m.Components[0].Receipt, &infra) != nil ||
		infra.Schema != "DiskGrowthInfrastructureCostV1" ||
		infra.SourceSHA256 != h.basis.sourceSHA || infra.ProjectNumber != s.number ||
		infra.CurrentMicros != m.Components[0].Micros || len(infra.Current) != 4 {
		return fail()
	}
	var infrastructureMicros, excludedMicros int64
	for i, item := range infra.Current {
		fields = nil
		var quote struct {
			Schema       string
			AmountMicros int64
		}
		if decodeVersionJSON(item.Receipt, &fields) != nil || json.Unmarshal(item.Receipt, &quote) != nil ||
			quote.Schema != "ctrldb.ctrlboard.dev/infrastructure-component-cost/v1" ||
			quote.AmountMicros < 0 || infrastructureMicros > math.MaxInt64-quote.AmountMicros {
			return fail()
		}
		infrastructureMicros += quote.AmountMicros
		if i < 2 {
			if item.ResourceID != "instance" || !bytes.Equal(item.Receipt, t.ExcludedCompute[i]) ||
				excludedMicros > math.MaxInt64-quote.AmountMicros {
				return fail()
			}
			excludedMicros += quote.AmountMicros
		}
	}
	if infrastructureMicros != infra.CurrentMicros || excludedMicros != t.ExcludedComputeMicros {
		return fail()
	}
	var input struct{ Workload growthMonthlyWorkload }
	if json.Unmarshal(m.Workload, &input) != nil {
		return fail()
	}
	checked, err := checkGrowthMonthlyWorkload(s, input.Workload, m.Month, now)
	if err != nil || !bytes.Equal(checked.JSON(), m.Workload) {
		return fail()
	}
	result.workload = input.Workload
	return result, nil
}

// This compares an approved model with a fresh in-process price for the same
// explicit workload. It grants no lock, host dispatch or VM effect. A stop may
// reduce a running bill that rose after consent, but must keep the reviewed
// retained-charge ceiling. Restart enforces both reviewed ceilings.
func compareOriginalVMMaintenanceApprovedCost(h *originalVMMaintenanceHistory, approval control.DeploymentApproval, runningRaw, retainedRaw []byte, fresh originalVMMaintenanceCost, now time.Time) ([]byte, error) {
	fail := func() ([]byte, error) { return nil, errVMMaintenanceCostApproval }
	approved, err := originalMaintenanceApprovedWorkload(h, approval, runningRaw, retainedRaw, now)
	if err != nil || !fresh.current(h.basis, now) {
		return fail()
	}
	review := h.review
	var currentRunning originalMaintenanceRunningWire
	var currentMonthly diskGrowthMonthlyWire
	if decodeVersionJSON(fresh.running, &currentRunning) != nil || decodeVersionJSON(currentRunning.ModeledMonthly, &currentMonthly) != nil ||
		currentRunning.SourceSHA256 != approved.running.SourceSHA256 || currentRunning.RecoverySHA256 != approved.running.RecoverySHA256 ||
		currentRunning.ProjectNumber != approved.running.ProjectNumber || !currentRunning.Month.Equal(approved.running.Month) ||
		currentRunning.Seconds != approved.running.Seconds || currentRunning.DataGiB != approved.running.DataGiB ||
		currentMonthly.SourceSHA256 != approved.monthly.SourceSHA256 || !currentMonthly.Month.Equal(approved.monthly.Month) ||
		currentMonthly.ApplyOperationID != approved.monthly.ApplyOperationID || currentMonthly.ApplyApprovalSHA256 != approved.monthly.ApplyApprovalSHA256 ||
		currentMonthly.CurrentDataGiB != approved.monthly.CurrentDataGiB || currentMonthly.NewDataGiB != approved.monthly.NewDataGiB ||
		!bytes.Equal(currentMonthly.Workload, approved.monthly.Workload) || len(currentMonthly.Components) != len(approved.monthly.Components) ||
		currentMonthly.BaselineMicros != fresh.cost.RunningMonthlyMicros || currentMonthly.CompleteWorkloadCoverage ||
		fresh.cost.RetainedMonthlyMicros > review.Cost.RetainedMonthlyMicros ||
		(review.Action == "restart" && fresh.cost.RunningMonthlyMicros > review.Cost.RunningMonthlyMicros) {
		return fail()
	}
	for i, component := range currentMonthly.Components {
		if component.Name != approved.monthly.Components[i].Name {
			return fail()
		}
	}
	until := fresh.cost.ValidUntil
	if approval.ValidUntil().Before(until) {
		until = approval.ValidUntil()
	}
	if !now.Before(until) {
		return fail()
	}
	comparison, err := json.Marshal(struct {
		Schema, ApprovalSHA256, ApprovedRunningSHA256, ApprovedRetainedSHA256 string
		AssumptionsMatch, CompleteWorkloadCoverage                            bool
		ExecutionAdmission                                                    string
		CurrentRunning, CurrentRetained                                       json.RawMessage
		ObservedAt, ValidUntil                                                time.Time
	}{"OriginalVMMaintenanceCostComparisonV1", approval.Scope().EnvelopeSHA256, review.Cost.RunningForecastSHA256,
		review.Cost.RetainedForecastSHA256, true, false, "not-established", fresh.RunningJSON(), fresh.RetainedJSON(), now, until})
	if err != nil || len(comparison) > 1<<20 || !h.current(now) || !approval.ValidAt(now) || !fresh.current(h.basis, now) {
		return fail()
	}
	return comparison, nil
}

// CompareOriginalVMMaintenanceCost is read-only. It reopens the original
// history and reprices the workload extracted from the two saved, approved
// forecast receipts; no separately supplied workload is trusted.
func (c *ReadClient) CompareOriginalVMMaintenanceCost(ctx context.Context, directory control.StateDirectory, approval control.DeploymentApproval, runningRaw, retainedRaw []byte) ([]byte, error) {
	fail := func() ([]byte, error) { return nil, errVMMaintenanceCostApproval }
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	now := c.clock().UTC()
	h, err := readOriginalVMMaintenanceHistory(directory, approval.PlanJSON(), now)
	if err != nil {
		return fail()
	}
	approved, err := originalMaintenanceApprovedWorkload(h, approval, runningRaw, retainedRaw, now)
	if err != nil || ctx.Err() != nil {
		return fail()
	}
	fresh, err := c.readOriginalVMMaintenanceCost(ctx, h.basis, approved.workload, approved.running.Month)
	if err != nil || ctx.Err() != nil {
		return fail()
	}
	return compareOriginalVMMaintenanceApprovedCost(h, approval, runningRaw, retainedRaw, fresh, c.clock().UTC())
}
