// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"time"

	"github.com/thelostorbital/ctrldb/internal/pricing"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// RestoreComputeUsage forecasts runs of the reviewed host's exact compute/disk
// profile in its home zone. Each run is charged for its full stated lifetime,
// including disk cleanup delay, even if that extends past the forecast window.
// This is not a runtime limit or a restore execution plan.
type RestoreComputeUsage struct {
	Runs                 int64 `json:"runs"`
	ComputeSecondsPerRun int64 `json:"computeSecondsPerRun"`
	DiskSecondsPerRun    int64 `json:"diskSecondsPerRun"`
}

func (u RestoreComputeUsage) Valid() bool {
	return u.Runs >= 0 && u.ComputeSecondsPerRun >= 60 && u.DiskSecondsPerRun >= u.ComputeSecondsPerRun
}

// PlannedRestoreCost covers only same-profile temporary VM and disk capacity.
// Network, Storage operations/downloads, logs, metrics and secrets are separate.
type PlannedRestoreCost struct {
	base                   PlannedInfrastructureCost
	usage                  RestoreComputeUsage
	seconds                int64
	costs                  []InfrastructureCost
	micros                 int64
	observedAt, validUntil time.Time
	document               []byte
}

func (v PlannedRestoreCost) JSON() []byte { return bytes.Clone(v.document) }
func (v PlannedRestoreCost) FreshFor(p provision.Plan, u RestoreComputeUsage, seconds int64, at time.Time) bool {
	if !u.Valid() || u != v.usage || seconds != v.seconds || len(v.document) == 0 || len(v.costs) != 4 || at.Before(v.observedAt) || !at.Before(v.validUntil) || !v.base.FreshFor(p, at) {
		return false
	}
	for _, cost := range v.costs {
		if !cost.FreshAt(at) {
			return false
		}
	}
	return true
}
func (v PlannedRestoreCost) Micros(p provision.Plan, u RestoreComputeUsage, seconds int64, at time.Time) (int64, error) {
	if !v.FreshFor(p, u, seconds, at) {
		return 0, catalogReadError(ReadFailureInvalid)
	}
	return v.micros, nil
}
func (c PricingCatalog) PricePlannedRestore(p provision.Plan, base PlannedInfrastructureCost, u RestoreComputeUsage, seconds int64, at time.Time) (PlannedRestoreCost, error) {
	fail := func() (PlannedRestoreCost, error) { return PlannedRestoreCost{}, catalogReadError(ReadFailureInvalid) }
	r, err := p.Review(at)
	if err != nil || !u.Valid() || seconds < 60 || !base.FreshFor(p, at) || !c.FreshAt(at) || c.request != (PricingCatalogRequest{Account: r.Account, Project: r.Project, Region: base.inventory.Region(), Service: pricing.ComputeCatalogService}) || c.projectNumber != base.costs[0].quote.catalog.projectNumber {
		return fail()
	}
	// Require the primary estimate to cover the same interval as this forecast.
	var baseWire struct {
		Seconds int64 `json:"seconds"`
	}
	if json.Unmarshal(base.JSON(), &baseWire) != nil || baseWire.Seconds != seconds {
		return fail()
	}
	items, err := p.InfrastructureUsage(base.inventory, u.ComputeSecondsPerRun, at)
	if err != nil || len(items) != 4 {
		return fail()
	}
	v := PlannedRestoreCost{base: base, usage: u, seconds: seconds, observedAt: at, validUntil: base.validUntil}
	if c.validUntil.Before(v.validUntil) {
		v.validUntil = c.validUntil
	}
	type component struct {
		ResourceID string          `json:"resourceId"`
		PerRun     json.RawMessage `json:"perRun"`
		Total      int64           `json:"amountMicros"`
	}
	var components []component
	for _, item := range items {
		if item.ResourceID == "boot-disk" || item.ResourceID == "data-disk" {
			item.Usage.Seconds = u.DiskSecondsPerRun
		}
		cost, err := c.PriceInfrastructure(item.Usage, at)
		if err != nil {
			return fail()
		}
		perRun, err := cost.Micros(at)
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
		Schema     string              `json:"schema"`
		Plan       string              `json:"planSha256"`
		Complete   bool                `json:"completeDeploymentEstimate"`
		Scope      string              `json:"scope"`
		Currency   string              `json:"currency"`
		Seconds    int64               `json:"seconds"`
		Usage      RestoreComputeUsage `json:"usage"`
		Zone       string              `json:"zone"`
		Profile    string              `json:"profile"`
		Subtotal   int64               `json:"subtotalMicros"`
		Until      time.Time           `json:"validUntil"`
		Components []component         `json:"components"`
	}{"PlannedRestoreCostV1", r.DocumentSHA256, false, "same-profile-isolated-restore-compute-disks-only", "USD", seconds, u, base.inventory.Zone(), "reviewed-primary-machine-and-allocated-disk-capacities", v.micros, v.validUntil, components})
	if err != nil {
		return fail()
	}
	return v, nil
}

func (c *ReadClient) ObservePlannedRestoreCost(ctx context.Context, p provision.Plan, base PlannedInfrastructureCost, u RestoreComputeUsage, seconds int64) (PlannedRestoreCost, error) {
	fail := func() (PlannedRestoreCost, error) { return PlannedRestoreCost{}, catalogReadError(ReadFailureInvalid) }
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !u.Valid() || seconds < 60 {
		return fail()
	}
	started := c.clock().UTC()
	r, err := p.Review(started)
	if err != nil || !base.FreshFor(p, started) {
		return fail()
	}
	until := started.Add(c.evidenceTTL)
	if base.validUntil.Before(until) {
		until = base.validUntil
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	catalog, err := c.ObservePricingCatalog(ctx, PricingCatalogRequest{Account: r.Account, Project: r.Project, Region: base.inventory.Region(), Service: pricing.ComputeCatalogService})
	if err != nil {
		return PlannedRestoreCost{}, err
	}
	finished := c.clock().UTC()
	if ctx.Err() != nil || finished.Before(started) || !finished.Before(until) {
		return fail()
	}
	if until.Before(catalog.validUntil) {
		catalog.validUntil = until
	}
	return catalog.PricePlannedRestore(p, base, u, seconds, finished)
}
