// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

var errVMMaintenanceAdmission = errors.New("original VM maintenance needs fresh approved cost, recovery, protected compute and authenticated backup ledger")

type OriginalVMMaintenanceAdmissionOptions struct {
	Directory                                 control.StateDirectory
	Approval                                  control.DeploymentApproval
	RunningForecastJSON, RetainedForecastJSON []byte
	// HostAccess supplies the original-host credential. It is called once,
	// after the cost and recovery reads and before the one-minute compute read,
	// so the slow reads do not consume the credential's lifetime and issuing it
	// does not consume the compute evidence's.
	HostAccess func(context.Context) (hosttransport.Request, error)
}

type vmMaintenanceAdmissionReads struct {
	cost     func(context.Context, *originalVMMaintenanceHistory, growthMonthlyWorkload, time.Time) (originalVMMaintenanceCost, error)
	recovery func(context.Context, *originalVMMaintenanceHistory) (originalVMMaintenanceRecovery, error)
	host     func(context.Context) error
	compute  func(context.Context, *originalVMMaintenanceHistory) (originalVMMaintenanceCompute, error)
	// stopped reads the instance between a restart's stop and start (the
	// provider check before the start); it replaces compute there.
	stopped    func(context.Context, *originalVMMaintenanceHistory) (string, error)
	quiescence func(context.Context, *diskGrowthBasis) (originalVMMaintenanceQuiescence, error)
	// beforeVMRead, when set, runs in a provider check after the cost and
	// recovery reads and before the VM read that starts its one-minute
	// validity: a restart renews its signed host request there, so no
	// renewal falls between that read and the stop it admits.
	beforeVMRead func() error
}

// This is a bounded read-only preflight for a reviewed original stop/restart.
// Its new observation hash will differ from the approved preview's hash because
// observation times change. It rechecks the same original identities, protected
// rehearsed route and exact reviewed backup-ledger digest instead of replaying
// snapshot bytes. An owner and a new effect-boundary read are still required.
func observeOriginalVMMaintenanceAdmission(ctx context.Context, h *originalVMMaintenanceHistory, approval control.DeploymentApproval, running, retained []byte, clock func() time.Time, ttl time.Duration, reads vmMaintenanceAdmissionReads) ([]byte, time.Time, error) {
	fail := func(stage string) ([]byte, time.Time, error) {
		return nil, time.Time{}, refusalError{errVMMaintenanceAdmission, stage}
	}
	if ctx == nil || ctx.Err() != nil || clock == nil || ttl <= 0 || ttl > observation.MaxEvidenceLifetime ||
		reads.cost == nil || reads.recovery == nil || reads.host == nil || reads.compute == nil || reads.quiescence == nil {
		return fail("inputs")
	}
	started := clock().UTC()
	approved, err := originalMaintenanceApprovedWorkload(h, approval, running, retained, started)
	if err != nil {
		return fail("approved workload")
	}
	until := started.Add(ttl)
	for _, bound := range []time.Time{approval.ValidUntil(), h.basis.recovery.validUntil} {
		if bound.Before(until) {
			until = bound
		}
	}
	if !started.Before(until) {
		return fail("window")
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	last := started
	current := func() bool {
		now := clock().UTC()
		ok := ctx.Err() == nil && !now.Before(last) && now.Before(until) && h.current(now) && approval.ValidAt(now)
		last = now
		return ok
	}
	cost, err := reads.cost(ctx, h, approved.workload, approved.running.Month)
	if err != nil || !current() || !cost.current(h.basis, last) {
		return fail("cost")
	}
	comparison, err := compareOriginalVMMaintenanceApprovedCost(h, approval, running, retained, cost, last)
	if err != nil || !current() {
		return fail("cost comparison")
	}
	if cost.cost.ValidUntil.Before(until) {
		until = cost.cost.ValidUntil
	}
	recovery, err := reads.recovery(ctx, h)
	if err != nil || !current() || recovery.observedAt.Before(started) || !recovery.current(h, last) {
		return fail("recovery")
	}
	if recovery.validUntil.Before(until) {
		until = recovery.validUntil
	}
	if err := reads.host(ctx); err != nil {
		return fail(refusalStage("host access", err))
	}
	if !current() || !recovery.current(h, last) {
		return fail("host access > evidence")
	}
	compute, err := reads.compute(ctx, h)
	if err != nil || !current() || compute.observedAt.Before(started) || !compute.current(h, last) || !recovery.current(h, last) {
		return fail("compute")
	}
	if compute.validUntil.Before(until) {
		until = compute.validUntil
	}
	host, err := reads.quiescence(ctx, h.basis)
	if err != nil {
		return fail(refusalStage("quiescence", err))
	}
	if host.RecordsSHA256() != h.review.ServiceEvidenceSHA256 {
		return fail("quiescence > service records changed since review")
	}
	if !current() || host.observedAt.Before(started) || !host.current(h.basis, last) || !recovery.current(h, last) || !compute.current(h, last) {
		return fail("quiescence > evidence")
	}
	if host.validUntil.Before(until) {
		until = host.validUntil
	}
	snapshot, snapshotSHA, err := originalMaintenanceResourceSnapshot(h.basis, recovery, compute, host)
	if err != nil || !current() || !last.Before(until) {
		return fail("snapshot")
	}
	completed := last
	receipt, err := json.Marshal(struct {
		Schema, ApprovalSHA256, ReviewSHA256, SourceSHA256, RecoverySHA256                         string
		ApprovedResourceObservationSHA256, CurrentResourceObservationSHA256, ServiceEvidenceSHA256 string
		CostComparison, CurrentResourceObservation                                                 json.RawMessage
		ObservedAt, CompletedAt, ValidUntil                                                        time.Time
	}{"OriginalVMMaintenanceAdmissionV1", approval.Scope().EnvelopeSHA256, h.digest, h.basis.sourceSHA, h.basis.recovery.digest,
		h.review.ResourceObservationSHA256, snapshotSHA, h.review.ServiceEvidenceSHA256,
		comparison, snapshot, started, completed, until})
	if err != nil || len(receipt) > 1<<20 || !current() || !last.Before(until) ||
		!cost.current(h.basis, last) || !recovery.current(h, last) || !compute.current(h, last) || !host.current(h.basis, last) ||
		backupHash(snapshot) != snapshotSHA || host.RecordsSHA256() != h.review.ServiceEvidenceSHA256 {
		return fail("receipt")
	}
	return receipt, until, nil
}

// InspectOriginalVMMaintenanceAdmission performs fresh pricing and provider
// reads, then an authenticated original-host read last. It neither acquires
// the cloud lock nor creates a maintenance fence or service/VM effect.
func (c *ReadClient) InspectOriginalVMMaintenanceAdmission(ctx context.Context, o OriginalVMMaintenanceAdmissionOptions) ([]byte, error) {
	fail := func() ([]byte, error) { return nil, errVMMaintenanceAdmission }
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	started := c.clock().UTC()
	h, err := readOriginalVMMaintenanceHistory(o.Directory, o.Approval.PlanJSON(), started)
	if err != nil || o.HostAccess == nil {
		return fail()
	}
	var access hosttransport.Request
	issued := false
	if _, err := originalMaintenanceApprovedWorkload(h, o.Approval, o.RunningForecastJSON, o.RetainedForecastJSON, started); err != nil {
		return fail()
	}
	receipt, until, err := observeOriginalVMMaintenanceAdmission(ctx, h, o.Approval, o.RunningForecastJSON, o.RetainedForecastJSON, c.clock, c.evidenceTTL, vmMaintenanceAdmissionReads{
		cost: func(ctx context.Context, h *originalVMMaintenanceHistory, workload growthMonthlyWorkload, month time.Time) (originalVMMaintenanceCost, error) {
			return c.readOriginalVMMaintenanceCost(ctx, h.basis, workload, month)
		},
		recovery: c.readOriginalVMMaintenanceRecovery,
		host: func(ctx context.Context) error {
			got, err := o.HostAccess(ctx)
			if err != nil || issued || !originalMaintenanceHostAccessMatches(h.basis, got, c.clock().UTC()) {
				return errVMMaintenanceAdmission
			}
			access, issued = got, true
			return nil
		},
		compute: c.readOriginalVMMaintenanceCompute,
		quiescence: func(ctx context.Context, b *diskGrowthBasis) (originalVMMaintenanceQuiescence, error) {
			if !issued {
				return originalVMMaintenanceQuiescence{}, errVMMaintenanceAdmission
			}
			return c.readOriginalVMMaintenanceQuiescence(ctx, b, access)
		},
	})
	finished := c.clock().UTC()
	if err != nil {
		var named refusalError
		if errors.As(err, &named) {
			return nil, err
		}
		return fail()
	}
	if ctx.Err() != nil || !issued || finished.Before(started) || !finished.Before(until) || !h.current(finished) ||
		!o.Approval.ValidAt(finished) || !originalMaintenanceHostAccessMatches(h.basis, access, finished) {
		return nil, refusalError{errVMMaintenanceAdmission, "after admission"}
	}
	return bytes.Clone(receipt), nil
}
