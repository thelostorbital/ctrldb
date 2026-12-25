// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"fmt"
	"sync"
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
// With stopped (the check before a restart's start), the instance is read in
// its stopped state instead of the running compute and disk binding.
func observeOriginalVMMaintenanceProviderBoundary(ctx context.Context, h *originalVMMaintenanceHistory, approval control.DeploymentApproval,
	running, retained []byte, clock func() time.Time, ttl time.Duration, stopped bool, reads vmMaintenanceAdmissionReads) (vmmaintenance.ProviderBoundary, error) {
	// Refusals are numbered in source order ("provider check step N").
	fail := func(step int) (vmmaintenance.ProviderBoundary, error) {
		return vmmaintenance.ProviderBoundary{}, refusalError{errVMMaintenanceAdmission, fmt.Sprintf("provider check step %d", step)}
	}
	if ctx == nil || ctx.Err() != nil || clock == nil || ttl <= 0 || ttl > observation.MaxEvidenceLifetime || reads.cost == nil || reads.recovery == nil ||
		!stopped && reads.compute == nil || stopped && reads.stopped == nil {
		return fail(1)
	}
	started := clock().UTC()
	approved, err := originalMaintenanceApprovedWorkload(h, approval, running, retained, started)
	if err != nil {
		return fail(2)
	}
	until := started.Add(ttl)
	for _, bound := range []time.Time{approval.ValidUntil(), h.basis.recovery.validUntil} {
		if bound.Before(until) {
			until = bound
		}
	}
	if !started.Before(until) {
		return fail(3)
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
	// The cost and recovery reads are independent and slow, so they run at once
	// (at live provider speed the recovery read takes minutes, and a restart
	// repeats this check five times within its 45-minute limit). Each read
	// finishes, so a refusal names the read that failed, not one cancelled by
	// it. The VM read is short-lived evidence, so it follows them and is
	// current when checked (live restart 11285591 refused at step 8 when it ran
	// alongside). Results are checked in source order.
	var (
		cost                             originalVMMaintenanceCost
		recovery                         originalVMMaintenanceRecovery
		compute                          originalVMMaintenanceCompute
		stoppedSHA                       string
		costErr, recoveryErr, computeErr error
	)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		cost, costErr = reads.cost(ctx, h, approved.workload, approved.running.Month)
	}()
	go func() {
		defer wg.Done()
		recovery, recoveryErr = reads.recovery(ctx, h)
	}()
	wg.Wait()
	if costErr != nil || !current() || !cost.current(h.basis, previous) {
		return fail(4)
	}
	comparison, err := compareOriginalVMMaintenanceApprovedCost(h, approval, running, retained, cost, previous)
	if err != nil || !current() {
		return fail(5)
	}
	if cost.cost.ValidUntil.Before(until) {
		until = cost.cost.ValidUntil
	}
	if recoveryErr != nil {
		return vmmaintenance.ProviderBoundary{}, refusalError{errVMMaintenanceAdmission, refusalStage("provider check step 6", recoveryErr)}
	}
	if !current() || recovery.observedAt.Before(started) || !recovery.current(h, previous) {
		return fail(6)
	}
	if recovery.validUntil.Before(until) {
		until = recovery.validUntil
	}
	if reads.beforeVMRead != nil {
		if err := reads.beforeVMRead(); err != nil || !current() || !recovery.current(h, previous) {
			return vmmaintenance.ProviderBoundary{}, refusalError{errVMMaintenanceAdmission, "provider check before VM read"}
		}
	}
	if stopped {
		stoppedSHA, computeErr = reads.stopped(ctx, h)
	} else {
		compute, computeErr = reads.compute(ctx, h)
	}
	computeSHA := ""
	if stopped {
		if computeErr != nil || !current() || !recovery.current(h, previous) {
			return fail(7)
		}
		computeSHA = stoppedSHA
	} else {
		if computeErr != nil || !current() || compute.observedAt.Before(started) || !compute.current(h, previous) || !recovery.current(h, previous) {
			return fail(8)
		}
		if compute.validUntil.Before(until) {
			until = compute.validUntil
		}
		computeSHA = compute.instanceSHA
	}
	computeCurrent := func() bool { return stopped || compute.current(h, previous) }
	completed := previous
	if completed.Add(time.Minute).Before(until) {
		until = completed.Add(time.Minute)
	}
	// A provider check lives at most five minutes from its start
	// (vmmaintenance.ProviderBoundary.ValidAt). At live provider speed its
	// reads take about four, so one minute after completion can pass that.
	if started.Add(5 * time.Minute).Before(until) {
		until = started.Add(5 * time.Minute)
	}
	result := vmmaintenance.ProviderBoundary{Schema: "OriginalVMMaintenanceProviderBoundaryV1", HistorySHA256: h.digest,
		ApprovalSHA256: approval.Scope().EnvelopeSHA256, RecoverySHA256: recovery.recoverySHA, RecoveryRouteSHA256: recovery.routeSHA,
		RecoveryProtectionSHA256: recovery.protectionSHA, ComputeSHA256: computeSHA, CostComparisonSHA256: backupHash(comparison),
		ObservedAt: started, CompletedAt: completed, ValidUntil: until}
	if !current() || !result.ValidAt(previous) || !cost.current(h.basis, previous) || !recovery.current(h, previous) || !computeCurrent() {
		return fail(9)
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
	return c.inspectOriginalVMMaintenanceProviderBoundary(ctx, h, o.Approval, o.RunningForecastJSON, o.RetainedForecastJSON, false)
}

// Owned recovery already retains the validated original history. The observer
// checks its seal, current journal bytes and approval before fresh provider reads
// and throughout the observation; it does not reuse a previous provider result.
func (c *ReadClient) inspectOriginalVMMaintenanceProviderBoundary(ctx context.Context, h *originalVMMaintenanceHistory,
	approval control.DeploymentApproval, running, retained []byte, stopped bool) (vmmaintenance.ProviderBoundary, error) {
	return c.inspectOriginalVMMaintenanceProviderBoundaryBefore(ctx, h, approval, running, retained, stopped, nil)
}

// inspectOriginalVMMaintenanceProviderBoundaryBefore runs beforeVMRead (when
// set) just before the VM read; see vmMaintenanceAdmissionReads.beforeVMRead.
func (c *ReadClient) inspectOriginalVMMaintenanceProviderBoundaryBefore(ctx context.Context, h *originalVMMaintenanceHistory,
	approval control.DeploymentApproval, running, retained []byte, stopped bool, beforeVMRead func() error) (vmmaintenance.ProviderBoundary, error) {
	if c == nil || c.boundary == nil || c.clock == nil {
		return vmmaintenance.ProviderBoundary{}, errVMMaintenanceAdmission
	}
	return observeOriginalVMMaintenanceProviderBoundary(ctx, h, approval, running, retained, c.clock, c.evidenceTTL, stopped,
		vmMaintenanceAdmissionReads{cost: func(ctx context.Context, h *originalVMMaintenanceHistory, workload growthMonthlyWorkload, month time.Time) (originalVMMaintenanceCost, error) {
			return c.readOriginalVMMaintenanceCost(ctx, h.basis, workload, month)
		}, recovery: c.readOriginalVMMaintenanceRecovery, compute: c.readOriginalVMMaintenanceCompute, stopped: c.readOriginalVMMaintenanceStoppedInstance,
			beforeVMRead: beforeVMRead})
}
