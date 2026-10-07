// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// Reobserve prices for the original approved workload. No old observation gets
// a new timestamp, and no inventory is manufactured from created resources.
func (c *ReadClient) refreshDeploymentCost(ctx context.Context, approval control.DeploymentApproval, original DeploymentCostComponents, seconds int64) (DeploymentCostComponents, error) {
	fail := func() (DeploymentCostComponents, error) {
		return DeploymentCostComponents{}, catalogReadError(ReadFailureInvalid)
	}
	if c == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	started := c.clock().UTC()
	if !approval.ValidAt(started) {
		return fail()
	}
	p, err := approval.ReviewedPlan()
	if err != nil {
		return fail()
	}
	until := started.Add(c.pricingLifetime())
	if approval.ValidUntil().Before(until) {
		until = approval.ValidUntil()
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	shape, err := c.observeDeploymentPricingShape(ctx, p, original.Infrastructure, until)
	if err != nil {
		return DeploymentCostComponents{}, err
	}
	requests := map[PricingCatalogRequest]bool{}
	for _, q := range original.quotes() {
		requests[q.catalog.request] = true
	}
	if len(requests) == 0 || len(requests) > 16 {
		return fail()
	}
	ordered := make([]PricingCatalogRequest, 0, len(requests))
	for r := range requests {
		if r.Account != approval.Scope().Account || r.Project != approval.Scope().Project {
			return fail()
		}
		ordered = append(ordered, r)
	}
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].Service != ordered[j].Service {
			return ordered[i].Service < ordered[j].Service
		}
		return ordered[i].Region < ordered[j].Region
	})
	previous := c.clock().UTC()
	// One batch: a single identity bracket and SDK discovery for every
	// catalog, so a refresh fits well inside the window it must renew.
	catalogs, err := c.observePricingCatalogs(ctx, ordered)
	if err != nil {
		return fail()
	}
	for _, request := range ordered {
		catalog, ok := catalogs[request]
		now := c.clock().UTC()
		if !ok || now.Before(previous) || !now.Before(until) || ctx.Err() != nil || !catalog.FreshAt(now) || catalog.request != request || catalog.projectNumber != shape.common.projectNumber {
			return fail()
		}
		if until.Before(catalog.validUntil) {
			catalog.validUntil = until
		}
		catalogs[request] = catalog
		previous = now
	}
	now := c.clock().UTC()
	if now.Before(previous) || !now.Before(until) || ctx.Err() != nil || !approval.ValidAt(now) {
		return fail()
	}
	fresh, err := repriceDeploymentCost(p, original, shape, catalogs, seconds, now, until)
	if err != nil {
		return fail()
	}
	if _, err := fresh.ReviewApproval(approval, seconds, c.clock().UTC()); err != nil || ctx.Err() != nil {
		return fail()
	}
	return fresh, nil
}

func repriceDeploymentCost(p provision.Plan, old DeploymentCostComponents, shape *deploymentPricingShape, catalogs map[PricingCatalogRequest]PricingCatalog, seconds int64, at, until time.Time) (DeploymentCostComponents, error) {
	var next DeploymentCostComponents
	fail := func() (DeploymentCostComponents, error) {
		return DeploymentCostComponents{}, catalogReadError(ReadFailureInvalid)
	}
	if len(old.Infrastructure.costs) != 4 || len(old.Internet.quotes) == 0 || len(old.Monitoring.quotes) == 0 || len(old.Archive.quotes) == 0 || len(old.Transfer.quotes) == 0 || len(old.NAT.cost.quotes) == 0 {
		return fail()
	}
	get := func(q PricingQuote) PricingCatalog { return catalogs[q.catalog.request] }
	compute := get(old.Infrastructure.costs[0].quote)
	var err error
	next.Infrastructure, err = priceInfrastructureCost(p, old.Infrastructure.inventory, shape, compute, seconds, at, until)
	if err != nil {
		return DeploymentCostComponents{}, fmt.Errorf("refresh infrastructure: %w", err)
	}
	forecast, err := provision.ParseStorageForecast(old.Storage.forecast, p, at)
	if err != nil {
		return DeploymentCostComponents{}, fmt.Errorf("refresh storage forecast: %w", err)
	}
	growth, err := provision.ParseBackupGrowthForecast(old.Storage.growth, p, at)
	if err != nil {
		return DeploymentCostComponents{}, fmt.Errorf("refresh backup growth: %w", err)
	}
	storage := map[string]PricingCatalog{}
	for _, cost := range old.Storage.costs {
		if len(cost.cost.quotes) == 0 {
			return fail()
		}
		q := get(cost.cost.quotes[0])
		storage[q.request.Region] = q
	}
	next.Storage, err = priceStorageForecast(p, forecast, seconds, storage, at)
	if err != nil {
		return DeploymentCostComponents{}, fmt.Errorf("refresh storage: %w", err)
	}
	next.Storage, err = next.Storage.WithBackupGrowth(p, forecast, growth, seconds, old.Storage.growthCopyBytes, at)
	if err != nil {
		return DeploymentCostComponents{}, fmt.Errorf("refresh storage: %w", err)
	}
	next.Copy, err = get(old.Copy.quote).PricePlannedStorageCopy(p, seconds, old.Copy.transferredBytes, at)
	if err != nil {
		return DeploymentCostComponents{}, fmt.Errorf("refresh storage copy: %w", err)
	}
	next.Internet, err = get(old.Internet.quotes[0]).PricePlannedInternet(p, seconds, old.Internet.outboundBytes, at)
	if err != nil {
		return DeploymentCostComponents{}, fmt.Errorf("refresh internet: %w", err)
	}
	next.Restore, err = compute.PricePlannedRestore(p, next.Infrastructure, old.Restore.usage, seconds, at)
	if err != nil {
		return DeploymentCostComponents{}, fmt.Errorf("refresh restore: %w", err)
	}
	services := func(quotes []PricingQuote) map[string]PricingCatalog {
		result := map[string]PricingCatalog{}
		for _, q := range quotes {
			c := get(q)
			if prior, ok := result[c.request.Service]; ok && prior.request != c.request {
				return nil
			}
			result[c.request.Service] = c
		}
		return result
	}
	next.Services, err = pricePlannedProtectionServices(p, old.Services.usage, services(old.Services.quotes), at)
	if err != nil {
		return DeploymentCostComponents{}, fmt.Errorf("refresh protection services: %w", err)
	}
	next.Monitoring, err = pricePlannedMonitoring(p, old.Monitoring.usage, get(old.Monitoring.quotes[0]), at)
	if err != nil {
		return DeploymentCostComponents{}, fmt.Errorf("refresh monitoring: %w", err)
	}
	next.Archive, err = pricePlannedAuditArchive(p, old.Archive.usage, get(old.Archive.quotes[0]), at)
	if err != nil {
		return DeploymentCostComponents{}, fmt.Errorf("refresh audit archive: %w", err)
	}
	next.NetworkLogs, err = pricePlannedNetworkLogs(p, old.NetworkLogs.usage, services(old.NetworkLogs.quotes), at)
	if err != nil {
		return DeploymentCostComponents{}, fmt.Errorf("refresh network logs: %w", err)
	}
	transfer, err := provision.ParseComputeTransferForecast(old.Transfer.forecast, p, at)
	if err != nil {
		return DeploymentCostComponents{}, fmt.Errorf("refresh compute transfer forecast: %w", err)
	}
	next.Transfer, err = get(old.Transfer.quotes[0]).PricePlannedComputeTransfer(p, transfer, seconds, at)
	if err != nil {
		return DeploymentCostComponents{}, fmt.Errorf("refresh compute transfer: %w", err)
	}
	next.NAT, err = get(old.NAT.cost.quotes[0]).PricePlannedPublicNAT(p, old.NAT.usage, at)
	if err != nil {
		return DeploymentCostComponents{}, fmt.Errorf("refresh NAT: %w", err)
	}
	return next, nil
}
