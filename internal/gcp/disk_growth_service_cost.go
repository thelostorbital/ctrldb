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
)

type growthServiceUsage struct {
	Protection pricing.ProtectionServiceUsage
	Monitoring pricing.MonitoringUsage
}

// These are two partial cost groups. The original secret-replica floor cannot
// establish current version counts, workload coverage or spending admission.
type diskGrowthServiceCost struct {
	usage                              growthServiceUsage
	quotes                             []PricingQuote
	protectionMicros, monitoringMicros int64
	observedAt, validUntil             time.Time
	document                           []byte
}

func (v diskGrowthServiceCost) JSON() []byte { return bytes.Clone(v.document) }

type growthServiceBasis struct {
	sourceSHA, region        string
	seconds, initialReplicas int64
	end                      time.Time
}

func growthServiceInputs(source *diskGrowthSource, u growthServiceUsage, month, now time.Time) (growthServiceBasis, error) {
	fail := func() (growthServiceBasis, error) { return growthServiceBasis{}, catalogReadError(ReadFailureInvalid) }
	if source == nil || !source.unchanged() || !iamValidUTC(now) || !iamValidUTC(month) || month.Day() != 1 || month.Hour() != 0 || month.Minute() != 0 || month.Second() != 0 || month.Nanosecond() != 0 {
		return fail()
	}
	end := month.AddDate(0, 1, 0)
	seconds := int64(end.Sub(month) / time.Second)
	if now.Before(month) || !now.Before(end) || now.Before(source.completion.CompletedAt) || u.Protection.Seconds != seconds || u.Monitoring.Seconds != seconds {
		return fail()
	}
	at := approvedAt(source.approval)
	profile, err := plannedStorageProfile(source.plan, "audit", at)
	if err != nil {
		return fail()
	}
	minimum, err := source.plan.InitialDeploymentVersionReplicas(at)
	if err != nil || u.Protection.ActiveVersionReplicas < minimum {
		return fail()
	}
	if _, _, err := u.Protection.BaseQuantity(pricing.LoggingIngestion); err != nil {
		return fail()
	}
	if _, _, err := u.Monitoring.BaseQuantity(pricing.MonitoringMetricVolume); err != nil {
		return fail()
	}
	files, err := json.Marshal(source.files)
	if err != nil {
		return fail()
	}
	return growthServiceBasis{backupHash(files), profile.Location, seconds, minimum, end}, nil
}
func priceDiskGrowthServices(source *diskGrowthSource, u growthServiceUsage, catalogs map[string]PricingCatalog, month, now time.Time) (diskGrowthServiceCost, error) {
	fail := func() (diskGrowthServiceCost, error) {
		return diskGrowthServiceCost{}, catalogReadError(ReadFailureInvalid)
	}
	basis, err := growthServiceInputs(source, u, month, now)
	if err != nil {
		return fail()
	}
	if len(catalogs) != 3 {
		return fail()
	}
	v := diskGrowthServiceCost{usage: u, observedAt: now, validUntil: basis.end}
	type component struct {
		Group, Product string
		Quantity       json.Number
		Unit           string
		Micros         int64
		Quote          json.RawMessage
	}
	var components []component
	add := func(group, product, service string, quantity json.Number, unit string, selectRate func(pricing.Catalog) (pricing.CatalogQuote, error)) bool {
		c, ok := catalogs[service]
		if !ok || !c.FreshAt(now) || c.request != (PricingCatalogRequest{Account: source.inputs.Account, Project: source.inputs.Project, Region: basis.region, Service: service}) || c.projectNumber != source.number {
			return false
		}
		selected, err := selectRate(c.catalog)
		if err != nil {
			return false
		}
		quote := PricingQuote{selected, c}
		amount, err := quote.ConservativeMicros(quantity, unit, now)
		if err != nil || amount < 0 {
			return false
		}
		total := &v.protectionMicros
		if group == "monitoring" {
			total = &v.monitoringMicros
		}
		if *total > math.MaxInt64-amount {
			return false
		}
		*total += amount
		v.quotes = append(v.quotes, quote)
		components = append(components, component{group, product, quantity, unit, amount, quote.JSON()})
		if c.validUntil.Before(v.validUntil) {
			v.validUntil = c.validUntil
		}
		return true
	}
	for _, product := range []pricing.ProtectionServiceProduct{pricing.LoggingIngestion, pricing.LoggingRetention, pricing.SecretVersionReplicas, pricing.SecretAccessOperations, pricing.SecretRotationNotifications} {
		quantity, unit, err := u.Protection.BaseQuantity(product)
		if err != nil || !add("protectionServices", string(product), product.Service(), quantity, unit, func(c pricing.Catalog) (pricing.CatalogQuote, error) {
			return c.SelectProtectionService(product, basis.region, now)
		}) {
			return fail()
		}
	}
	for _, product := range []pricing.MonitoringProduct{pricing.MonitoringMetricVolume, pricing.MonitoringQueryUnits} {
		quantity, unit, err := u.Monitoring.BaseQuantity(product)
		if err != nil || !add("monitoring", string(product), pricing.MonitoringCatalogService, quantity, unit, func(c pricing.Catalog) (pricing.CatalogQuote, error) {
			return c.SelectMonitoring(product, basis.region, now)
		}) {
			return fail()
		}
	}
	if v.protectionMicros > math.MaxInt64-v.monitoringMicros {
		return fail()
	}
	v.document, err = json.Marshal(struct {
		Schema, SourceSHA256, ApplyOperationID, ApplyApprovalSHA256, ProjectNumber, Currency string
		Month                                                                                time.Time
		Usage                                                                                growthServiceUsage
		ProtectionMicros, MonitoringMicros, InitialVersionReplicaFloor                       int64
		CompleteDeploymentEstimate                                                           bool
		Components                                                                           []component
		ObservedAt, ValidUntil                                                               time.Time
	}{"DiskGrowthServiceCostV1", basis.sourceSHA, source.approval.Scope().OperationID, source.approval.Scope().EnvelopeSHA256, source.number, "USD", month, u, v.protectionMicros, v.monitoringMicros, basis.initialReplicas, false, components, now, v.validUntil})
	if err != nil || !source.unchanged() {
		return fail()
	}
	return v, nil
}
func (c *ReadClient) readDiskGrowthServiceCost(ctx context.Context, source *diskGrowthSource, u growthServiceUsage, month time.Time) (diskGrowthServiceCost, error) {
	fail := func() (diskGrowthServiceCost, error) {
		return diskGrowthServiceCost{}, catalogReadError(ReadFailureInvalid)
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	started := c.clock().UTC()
	basis, err := growthServiceInputs(source, u, month, started)
	if err != nil {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, c.pricingLifetime())
	defer cancel()
	var requests []PricingCatalogRequest
	for _, service := range []string{pricing.LoggingCatalogService, pricing.SecretManagerCatalogService, pricing.MonitoringCatalogService} {
		requests = append(requests, PricingCatalogRequest{Account: source.inputs.Account, Project: source.inputs.Project, Region: basis.region, Service: service})
	}
	observed, err := c.observePricingCatalogs(ctx, requests)
	if err != nil {
		return fail()
	}
	catalogs := map[string]PricingCatalog{}
	for _, r := range requests {
		catalogs[r.Service] = observed[r]
	}
	now := c.clock().UTC()
	if ctx.Err() != nil || now.Before(started) {
		return fail()
	}
	result, err := priceDiskGrowthServices(source, u, catalogs, month, now)
	finished := c.clock().UTC()
	if err != nil || ctx.Err() != nil || finished.Before(now) || !finished.Before(result.validUntil) || !source.unchanged() {
		return fail()
	}
	return result, nil
}
