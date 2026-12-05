// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

type OriginalVMMaintenanceProviderBoundaryOptions struct {
	Directory                                 control.StateDirectory
	Approval                                  control.DeploymentApproval
	RunningForecastJSON, RetainedForecastJSON []byte
}

// observeOriginalVMMaintenanceProviderBoundary deliberately has no host read:
// the retained native maintenance session now owns its gate and fence. The
// controller must keep ownership across this read and the later authenticated
// host decision, which independently rechecks paused/drained recovery state.
func observeOriginalVMMaintenanceProviderBoundary(ctx context.Context, h *originalVMMaintenanceHistory, approval control.DeploymentApproval,
	running, retained []byte, clock func() time.Time, ttl time.Duration, reads vmMaintenanceAdmissionReads) (vmmaintenance.ProviderBoundary, error) {
	fail := func() (vmmaintenance.ProviderBoundary, error) {
		return vmmaintenance.ProviderBoundary{}, errVMMaintenanceAdmission
	}
	if ctx == nil || ctx.Err() != nil || clock == nil || ttl <= 0 || ttl > observation.MaxEvidenceLifetime || reads.cost == nil || reads.recovery == nil || reads.compute == nil {
		return fail()
	}
	started := clock().UTC()
	approved, err := originalMaintenanceApprovedWorkload(h, approval, running, retained, started)
	if err != nil {
		return fail()
	}
	until := started.Add(ttl)
	for _, bound := range []time.Time{approval.ValidUntil(), h.basis.recovery.validUntil} {
		if bound.Before(until) {
			until = bound
		}
	}
	if !started.Before(until) {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	previous := started
	current := func() bool {
		now := clock().UTC()
		valid := ctx.Err() == nil && !now.Before(previous) && now.Before(until) && h.current(now) && approval.ValidAt(now)
		previous = now
		return valid
	}
	cost, err := reads.cost(ctx, h, approved.workload, approved.running.Month)
	if err != nil || !current() || !cost.current(h.basis, previous) {
		return fail()
	}
	comparison, err := compareOriginalVMMaintenanceApprovedCost(h, approval, running, retained, cost, previous)
	if err != nil || !current() {
		return fail()
	}
	if cost.cost.ValidUntil.Before(until) {
		until = cost.cost.ValidUntil
	}
	recovery, err := reads.recovery(ctx, h)
	if err != nil || !current() || recovery.observedAt.Before(started) || !recovery.current(h, previous) {
		return fail()
	}
	if recovery.validUntil.Before(until) {
		until = recovery.validUntil
	}
	compute, err := reads.compute(ctx, h)
	if err != nil || !current() || compute.observedAt.Before(started) || !compute.current(h, previous) || !recovery.current(h, previous) {
		return fail()
	}
	if compute.validUntil.Before(until) {
		until = compute.validUntil
	}
	completed := previous
	if completed.Add(time.Minute).Before(until) {
		until = completed.Add(time.Minute)
	}
	result := vmmaintenance.ProviderBoundary{Schema: "OriginalVMMaintenanceProviderBoundaryV1", HistorySHA256: h.digest,
		ApprovalSHA256: approval.Scope().EnvelopeSHA256, RecoverySHA256: recovery.recoverySHA, RecoveryRouteSHA256: recovery.routeSHA,
		RecoveryProtectionSHA256: recovery.protectionSHA, ComputeSHA256: compute.instanceSHA, CostComparisonSHA256: backupHash(comparison),
		ObservedAt: started, CompletedAt: completed, ValidUntil: until}
	if !current() || !result.ValidAt(previous) || !cost.current(h.basis, previous) || !recovery.current(h, previous) || !compute.current(h, previous) {
		return fail()
	}
	return result, nil
}

// InspectOriginalVMMaintenanceProviderBoundary reads approved current pricing,
// the protected rehearsed recovery route, and exact original compute custody.
// It performs no host inspection, acquires no lock and supplies no stop permit.
// A caller must hold the original owner and authenticated host session through
// this read and every later effect; ordinary admission remains required first.
func (c *ReadClient) InspectOriginalVMMaintenanceProviderBoundary(ctx context.Context, o OriginalVMMaintenanceProviderBoundaryOptions) (vmmaintenance.ProviderBoundary, error) {
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return vmmaintenance.ProviderBoundary{}, errVMMaintenanceAdmission
	}
	h, err := readOriginalVMMaintenanceHistory(o.Directory, o.Approval.PlanJSON(), c.clock().UTC())
	if err != nil {
		return vmmaintenance.ProviderBoundary{}, errVMMaintenanceAdmission
	}
	return c.inspectOriginalVMMaintenanceProviderBoundary(ctx, h, o.Approval, o.RunningForecastJSON, o.RetainedForecastJSON)
}

// Owned recovery already retains the validated original history. The observer
// checks its seal, current journal bytes and approval before fresh provider reads
// and throughout the observation; it does not reuse a previous provider result.
func (c *ReadClient) inspectOriginalVMMaintenanceProviderBoundary(ctx context.Context, h *originalVMMaintenanceHistory,
	approval control.DeploymentApproval, running, retained []byte) (vmmaintenance.ProviderBoundary, error) {
	if c == nil || c.boundary == nil || c.clock == nil {
		return vmmaintenance.ProviderBoundary{}, errVMMaintenanceAdmission
	}
	return observeOriginalVMMaintenanceProviderBoundary(ctx, h, approval, running, retained, c.clock, c.evidenceTTL,
		vmMaintenanceAdmissionReads{cost: func(ctx context.Context, h *originalVMMaintenanceHistory, workload growthMonthlyWorkload, month time.Time) (originalVMMaintenanceCost, error) {
			return c.readOriginalVMMaintenanceCost(ctx, h.basis, workload, month)
		}, recovery: c.readOriginalVMMaintenanceRecovery, compute: c.readOriginalVMMaintenanceCompute})
}
