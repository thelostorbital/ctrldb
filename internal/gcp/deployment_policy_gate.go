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
)

// The seed controller checks cost/ownership here; the same concrete store
// independently checks current identity, original bucket/guard, exact policy
// permissions and object generations at every read and conditional create.
func (o *approvedDeploymentOwnership) RevalidatePolicySeeds(ctx context.Context, a control.DeploymentApproval, evidence control.OwnershipEvidence, estimate int64, report func(string)) ([]byte, time.Time, error) {
	return o.revalidatePolicySeeds(ctx, a, evidence, estimate, true, report)
}
func (o *approvedDeploymentOwnership) revalidatePolicySeeds(ctx context.Context, a control.DeploymentApproval, evidence control.OwnershipEvidence, estimate int64, refresh bool, report func(string)) ([]byte, time.Time, error) {
	step := func(name string) {
		if report != nil {
			report(name)
		}
	}
	step("initial ownership freshness")
	if o == nil || o.store == nil || o.storage.gate == nil || o.binding == nil {
		return nil, time.Time{}, errDeploymentPolicyInsert
	}
	if ctx == nil || ctx.Err() != nil || !evidence.FreshAt(o.store.read.clock().UTC()) {
		return nil, time.Time{}, errDeploymentPolicyInsert
	}
	if refresh {
		step("price validation")
		changed, err := o.storage.gate.refreshPrices(ctx, a, true)
		if err != nil {
			return nil, time.Time{}, err
		}
		if changed {
			original := evidence.Record()
			evidence, err = o.binding.Observe(ctx)
			if err != nil || evidence.Record().AcquisitionID != original.AcquisitionID {
				return nil, time.Time{}, errDeploymentPolicyInsert
			}
		}
	}
	l := o.store
	// The controller supervises this admission with duringWork, so slow full
	// custody reads can run while the actor keeps ownership current.
	step("custody refresh")
	if err := l.preparePolicyCustody(ctx); err != nil {
		var refresh custodyRefreshError
		if errors.As(err, &refresh) {
			step("custody refresh: " + refresh.reason)
		}
		return nil, time.Time{}, err
	}
	var err error
	step("current ownership observation")
	evidence, err = o.binding.Observe(ctx)
	if err != nil {
		return nil, time.Time{}, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	g := o.storage.gate
	g.mu.Lock()
	defer g.mu.Unlock()
	fail := func() ([]byte, time.Time, error) { return nil, time.Time{}, errDeploymentPolicyInsert }
	step("current approval and custody")
	at := g.read.clock().UTC()
	if l.failed || l.released || l.owned == nil || l.owned.Record.State != control.LockStateHeld || !bytes.Equal(l.approval.JSON(), a.JSON()) || !g.current(ctx, a) || !evidence.FreshAt(at) {
		return fail()
	}
	step("same acquisition")
	r := evidence.Record()
	if !deploymentLiveLockMatchesApproval(r, a, at) || !deploymentLiveLockMatchesApproval(l.owned.Record, a, at) || r.State != control.LockStateHeld || r.AcquisitionID != l.owned.Record.AcquisitionID || r.Holder == nil || l.owned.Record.Holder == nil || *r.Holder != *l.owned.Record.Holder || r.AcquiredAt == nil || l.owned.Record.AcquiredAt == nil || !r.AcquiredAt.Equal(*l.owned.Record.AcquiredAt) {
		return fail()
	}
	step("cost ceiling")
	at = g.read.clock().UTC()
	review, err := g.parts.ReviewApproval(a, g.seconds, at)
	var cost struct {
		Forecast struct {
			SubtotalMicros int64
			ValidUntil     time.Time
		}
	}
	if err != nil || json.Unmarshal(review, &cost) != nil || estimate != g.estimate || cost.Forecast.SubtotalMicros > estimate {
		return fail()
	}
	// This receipt bounds cost admission, not ownership freshness. The
	// controller continuously renews ownership and requires a fresh observation
	// before each write; the concrete store checks the same live lease again.
	until := a.ValidUntil()
	for _, limit := range []time.Time{g.until, cost.Forecast.ValidUntil, a.ValidUntil(), *l.owned.Record.LeaseUntil} {
		if limit.Before(until) {
			until = limit
		}
	}
	step("final admission deadline and journal")
	now := g.read.clock().UTC()
	if now.Before(at) || !now.Before(until) || !evidence.FreshAt(now) || ctx.Err() != nil || !g.journal.unchanged() {
		return fail()
	}
	g.last = now
	raw, err := json.Marshal(struct {
		Schema, ApprovalSHA256, ReviewSHA256, OwnershipSHA256, CostRecord, CostRecordSHA256 string
		Ownership                                                                           json.RawMessage
		EstimatedRunMicros                                                                  int64
		ValidUntil                                                                          time.Time
	}{"DeploymentPolicySeedAdmissionV1", a.Scope().EnvelopeSHA256, backupHash(g.journal.records["review"].data), evidence.SHA256(), g.priceRecord, backupHash(g.journal.records[g.priceRecord].data), evidence.JSON(), estimate, until})
	if err != nil {
		return fail()
	}
	return raw, until, nil
}

// Continue directly from original storage/acquisition. The estimate is derived
// from the current approved component results, never caller-supplied or saved
// policy JSON. Any failure stops renewal without releasing the remote lock.
func (o *approvedDeploymentOwnership) createPolicySeeds(ctx context.Context) (outcomes []control.SeedOutcome, err error) {
	if o == nil || o.store == nil || o.manager == nil || o.binding == nil || o.storage.gate == nil {
		return nil, errDeploymentPolicyInsert
	}
	defer func() {
		if err != nil {
			_ = o.manager.Stop(context.Background())
		}
	}()
	g := o.storage.gate
	if _, err = g.refreshPrices(ctx, g.approval, false); err != nil {
		return nil, err
	}
	g.mu.Lock()
	at := g.read.clock().UTC()
	var review []byte
	if g.current(ctx, g.approval) {
		review, err = g.parts.ReviewApproval(g.approval, g.seconds, at)
	} else {
		err = errDeploymentPolicyInsert
	}
	g.mu.Unlock()
	var cost struct {
		Forecast struct{ SubtotalMicros int64 }
	}
	if err != nil || json.Unmarshal(review, &cost) != nil {
		return nil, errDeploymentPolicyInsert
	}
	store, err := newDeploymentPolicyStore(o.store, g.estimate)
	if err != nil {
		return nil, err
	}
	return control.CreateDeploymentPolicySeeds(ctx, control.DeploymentPolicySeedOptions{
		Owner: o.binding, Approval: g.approval, EstimatedRunMicros: g.estimate,
		Store: store, Gate: o, Directory: g.journal.directory, Clock: g.read.clock,
	})
}
