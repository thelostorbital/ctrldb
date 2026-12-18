// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"math"
	"time"
)

// Restore capacity uses the proposed expanded data disk and the original host
// shape. Full VM and disk lifetimes are charged even beyond the monthly window.
// This does not authorize a restore or prove cleanup or NAT coverage.
type diskGrowthRestoreCost struct {
	base                   diskGrowthInfrastructureCost
	usage                  RestoreComputeUsage
	costs                  []InfrastructureCost
	micros                 int64
	observedAt, validUntil time.Time
	document               []byte
}

func (v diskGrowthRestoreCost) JSON() []byte { return bytes.Clone(v.document) }
func priceDiskGrowthRestore(source *diskGrowthSource, shape diskGrowthPricingShape, catalog PricingCatalog, currentGiB, newGiB int64, u RestoreComputeUsage, month, now time.Time) (diskGrowthRestoreCost, error) {
	fail := func() (diskGrowthRestoreCost, error) {
		return diskGrowthRestoreCost{}, catalogReadError(ReadFailureInvalid)
	}
	if source == nil || !u.Valid() || now.Before(source.completion.CompletedAt) {
		return fail()
	}
	base, err := priceDiskGrowthInfrastructure(source, shape, catalog, currentGiB, newGiB, month, now)
	if err != nil {
		return fail()
	}
	usage, err := source.plan.DiskGrowthInfrastructureUsage(shape.Machine, currentGiB, newGiB, u.ComputeSecondsPerRun, approvedAt(source.approval))
	if err != nil || len(usage.Current) != 4 {
		return fail()
	}
	v := diskGrowthRestoreCost{base: base, usage: u, observedAt: now, validUntil: base.validUntil}
	type component struct {
		ResourceID   string
		PerRun       json.RawMessage
		AmountMicros int64
	}
	var components []component
	for _, item := range usage.Current {
		if item.ResourceID == "data-disk" {
			item.Usage.Capacity = newGiB
		}
		if item.ResourceID == "data-disk" || item.ResourceID == "boot-disk" {
			item.Usage.Seconds = u.DiskSecondsPerRun
		}
		cost, err := catalog.PriceInfrastructure(item.Usage, now)
		if err != nil {
			return fail()
		}
		perRun, err := cost.Micros(now)
		if err != nil || perRun < 0 || (perRun > 0 && u.Runs > math.MaxInt64/perRun) {
			return fail()
		}
		amount := perRun * u.Runs
		if v.micros > math.MaxInt64-amount {
			return fail()
		}
		v.micros += amount
		v.costs = append(v.costs, cost)
		components = append(components, component{"restore-" + item.ResourceID, cost.JSON(), amount})
	}
	v.document, err = json.Marshal(struct {
		Schema, SourceSHA256, ApplyOperationID, ApplyApprovalSHA256, ProjectNumber, Currency string
		Month                                                                                time.Time
		Usage                                                                                RestoreComputeUsage
		CurrentDataGiB, RestoredDataGiB, SubtotalMicros                                      int64
		Base                                                                                 json.RawMessage
		Components                                                                           []component
		CompleteDeploymentEstimate                                                           bool
		ObservedAt, ValidUntil                                                               time.Time
	}{"DiskGrowthRestoreCostV1", shape.SourceSHA256, source.approval.Scope().OperationID, source.approval.Scope().EnvelopeSHA256, source.number, "USD", month, u, currentGiB, newGiB, v.micros, base.JSON(), components, false, now, v.validUntil})
	if err != nil || !source.unchanged() {
		return fail()
	}
	return v, nil
}
