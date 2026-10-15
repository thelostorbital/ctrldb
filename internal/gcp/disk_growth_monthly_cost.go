// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"math"
	"time"
)

type diskGrowthMonthlyComponent struct {
	Name       string
	Micros     int64
	ValidUntil time.Time
	Receipt    json.RawMessage
}

type diskGrowthMonthlyWire struct {
	Schema, SourceSHA256, ApplyOperationID, ApplyApprovalSHA256, ProjectNumber, Currency string
	Month                                                                                time.Time
	CurrentDataGiB, NewDataGiB, BaselineMicros, IncrementMicros, TotalMicros             int64
	Workload                                                                             json.RawMessage
	Components                                                                           []diskGrowthMonthlyComponent
	Increment                                                                            json.RawMessage
	CompleteWorkloadCoverage                                                             bool
	RetainedStorage                                                                      json.RawMessage `json:",omitempty"`
	SecretInventory                                                                      json.RawMessage `json:",omitempty"`
	NATInventory                                                                         json.RawMessage `json:",omitempty"`
	ObservedAt, ValidUntil                                                               time.Time
}

type growthMonthlyBasis struct {
	workload               growthWorkloadEvidence
	storage, network       []PricingCatalogRequest
	services               map[string]PricingCatalogRequest
	compute, copy, archive PricingCatalogRequest
	requests               []PricingCatalogRequest
}

func growthMonthlyInputs(source *diskGrowthSource, u growthMonthlyWorkload, month, now time.Time) (growthMonthlyBasis, error) {
	fail := func() (growthMonthlyBasis, error) { return growthMonthlyBasis{}, catalogReadError(ReadFailureInvalid) }
	workload, err := checkGrowthMonthlyWorkload(source, u, month, now)
	if err != nil {
		return fail()
	}
	storage, err := growthStorageInputs(source, u.Storage, month, now)
	if err != nil {
		return fail()
	}
	network, err := growthNetworkInputs(source, u.Network, month, now)
	if err != nil {
		return fail()
	}
	services, err := growthServiceInputs(source, u.Services, month, now)
	if err != nil {
		return fail()
	}
	copyBasis, err := growthCopyInputs(source, u.CopyBytes, month, now)
	if err != nil {
		return fail()
	}
	archive, err := growthArchiveInputs(source, u.Archive, month, now)
	if err != nil {
		return fail()
	}
	b := growthMonthlyBasis{workload: workload, storage: storage.requests, network: network.requests, services: map[string]PricingCatalogRequest{}, compute: PricingCatalogRequest{Account: source.inputs.Account, Project: source.inputs.Project, Region: source.inputs.Region, Service: pricing.ComputeCatalogService}, copy: copyBasis.request, archive: archive.request}
	add := func(r PricingCatalogRequest) {
		for _, old := range b.requests {
			if old == r {
				return
			}
		}
		b.requests = append(b.requests, r)
	}
	add(b.compute)
	for _, r := range b.storage {
		add(r)
	}
	for _, r := range b.network {
		add(r)
	}
	for _, service := range []string{pricing.LoggingCatalogService, pricing.SecretManagerCatalogService, pricing.MonitoringCatalogService} {
		r := PricingCatalogRequest{Account: source.inputs.Account, Project: source.inputs.Project, Region: services.region, Service: service}
		b.services[service] = r
		add(r)
	}
	add(b.copy)
	add(b.archive)
	return b, nil
}

// All eleven groups are priced together with one source, month and assumptions.
// Baseline includes the supplied workload (including expanded restore disks);
// Increment is only the permanent disk expansion. Neither subtotal establishes
// observed workload coverage, a spending limit or disk-growth authority.
type diskGrowthMonthlyCost struct {
	sourceSHA, documentSHA                       string
	month                                        time.Time
	seconds, currentGiB, newGiB                  int64
	incrementDocument                            []byte
	baselineMicros, incrementMicros, totalMicros int64
	observedAt, validUntil                       time.Time
	document                                     []byte
	retained                                     *diskGrowthRetained
	secrets                                      *diskGrowthSecrets
	nat                                          *diskGrowthNAT
	infrastructure                               []InfrastructureCost
}

func (v diskGrowthMonthlyCost) JSON() []byte { return bytes.Clone(v.document) }
func priceDiskGrowthMonthly(source *diskGrowthSource, shape diskGrowthPricingShape, u growthMonthlyWorkload, catalogs map[PricingCatalogRequest]PricingCatalog, currentGiB, newGiB int64, month, now time.Time) (diskGrowthMonthlyCost, error) {
	fail := func() (diskGrowthMonthlyCost, error) {
		return diskGrowthMonthlyCost{}, catalogReadError(ReadFailureInvalid)
	}
	basis, err := growthMonthlyInputs(source, u, month, now)
	if err != nil || len(catalogs) != len(basis.requests) {
		return fail()
	}
	for _, r := range basis.requests {
		c, ok := catalogs[r]
		if !ok || c.request != r || c.projectNumber != source.number || !c.FreshAt(now) {
			return fail()
		}
	}
	subset := func(requests []PricingCatalogRequest) map[PricingCatalogRequest]PricingCatalog {
		m := map[PricingCatalogRequest]PricingCatalog{}
		for _, r := range requests {
			m[r] = catalogs[r]
		}
		return m
	}
	restore, err := priceDiskGrowthRestore(source, shape, catalogs[basis.compute], currentGiB, newGiB, u.Restore, month, now)
	if err != nil {
		return fail()
	}
	infrastructure := restore.base
	storage, err := priceDiskGrowthStorage(source, u.Storage, subset(basis.storage), month, now)
	if err != nil {
		return fail()
	}
	network, err := priceDiskGrowthNetwork(source, u.Network, subset(basis.network), month, now)
	if err != nil {
		return fail()
	}
	serviceCatalogs := map[string]PricingCatalog{}
	for service, r := range basis.services {
		serviceCatalogs[service] = catalogs[r]
	}
	services, err := priceDiskGrowthServices(source, u.Services, serviceCatalogs, month, now)
	if err != nil {
		return fail()
	}
	copyCost, err := priceDiskGrowthCopy(source, u.CopyBytes, catalogs[basis.copy], month, now)
	if err != nil {
		return fail()
	}
	internet, err := priceDiskGrowthInternet(source, u.InternetBytes, catalogs[basis.compute], month, now)
	if err != nil {
		return fail()
	}
	archive, err := priceDiskGrowthArchive(source, u.Archive, catalogs[basis.archive], month, now)
	if err != nil {
		return fail()
	}
	transfer, err := priceDiskGrowthTransfer(source, u.Transfer, catalogs[basis.compute], month, now)
	if err != nil {
		return fail()
	}
	parts := []diskGrowthMonthlyComponent{
		{"computeAndDisks", infrastructure.currentMicros, infrastructure.validUntil, infrastructure.JSON()},
		{"storage", storage.micros, storage.validUntil, storage.JSON()},
		{"backupCopy", copyCost.micros, copyCost.validUntil, copyCost.JSON()},
		{"premiumInternet", internet.micros, internet.validUntil, internet.JSON()},
		{"restoreCapacity", restore.micros, restore.validUntil, restore.JSON()},
		{"protectionServices", services.protectionMicros, services.validUntil, services.JSON()},
		{"monitoring", services.monitoringMicros, services.validUntil, services.JSON()},
		{"auditArchive", archive.micros, archive.validUntil, archive.JSON()},
		{"networkLogs", network.logMicros, network.validUntil, network.JSON()},
		{"computeTransfer", transfer.micros, transfer.validUntil, transfer.JSON()},
		{"publicNAT", network.natMicros, network.validUntil, network.JSON()},
	}
	v := diskGrowthMonthlyCost{incrementMicros: infrastructure.incrementMicros, observedAt: now, validUntil: infrastructure.validUntil}
	v.infrastructure = append([]InfrastructureCost(nil), infrastructure.current...)
	for _, p := range parts {
		if p.Micros < 0 || v.baselineMicros > math.MaxInt64-p.Micros || !now.Before(p.ValidUntil) || !json.Valid(p.Receipt) {
			return fail()
		}
		v.baselineMicros += p.Micros
		if p.ValidUntil.Before(v.validUntil) {
			v.validUntil = p.ValidUntil
		}
	}
	if v.incrementMicros <= 0 || v.baselineMicros > math.MaxInt64-v.incrementMicros {
		return fail()
	}
	v.totalMicros = v.baselineMicros + v.incrementMicros
	v.document, err = json.Marshal(diskGrowthMonthlyWire{"DiskGrowthMonthlyCostV1", basis.workload.sourceSHA, source.approval.Scope().OperationID, source.approval.Scope().EnvelopeSHA256, source.number, "USD", month, currentGiB, newGiB, v.baselineMicros, v.incrementMicros, v.totalMicros, basis.workload.JSON(), parts, infrastructure.increment.JSON(), false, nil, nil, nil, now, v.validUntil})
	if err != nil || !source.unchanged() {
		return fail()
	}
	v.sourceSHA = basis.workload.sourceSHA
	v.documentSHA = backupHash(v.document)
	v.month = month
	v.seconds = basis.workload.seconds
	v.currentGiB, v.newGiB = currentGiB, newGiB
	v.incrementDocument = infrastructure.increment.JSON()
	return v, nil
}
func (c *ReadClient) readDiskGrowthMonthlyCost(ctx context.Context, source *diskGrowthSource, u growthMonthlyWorkload, currentGiB, newGiB int64, month time.Time) (diskGrowthMonthlyCost, error) {
	fail := func() (diskGrowthMonthlyCost, error) {
		return diskGrowthMonthlyCost{}, catalogReadError(ReadFailureInvalid)
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	started := c.clock().UTC()
	if _, err := growthRetainedTargets(source); err != nil {
		return fail()
	}
	if _, err := source.originalSecrets(); err != nil {
		return fail()
	}
	if _, err := source.originalRouter(); err != nil {
		return fail()
	}
	basis, err := growthMonthlyInputs(source, u, month, started)
	if err != nil {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, c.evidenceTTL)
	defer cancel()
	runtime, err := c.sdkRuntime(ctx)
	if err != nil {
		return fail()
	}
	retained, err := c.readDiskGrowthRetained(ctx, runtime, source)
	if err != nil || !retained.coveredBy(source, u, c.clock().UTC()) {
		return fail()
	}
	secrets, err := c.readDiskGrowthSecrets(ctx, runtime, source)
	if err != nil || !secrets.coveredBy(source, u.Services.Protection.ActiveVersionReplicas, c.clock().UTC()) {
		return fail()
	}
	nat, err := c.readDiskGrowthNAT(ctx, runtime, source)
	if err != nil || !nat.coveredBy(source, u.Network.NAT.ExternalIPs, c.clock().UTC()) {
		return fail()
	}
	shape, err := c.readDiskGrowthPricingShape(ctx, source)
	if err != nil {
		return fail()
	}
	catalogs, err := c.observePricingCatalogs(ctx, basis.requests)
	if err != nil {
		return fail()
	}
	now := c.clock().UTC()
	if ctx.Err() != nil || now.Before(started) {
		return fail()
	}
	result, err := priceDiskGrowthMonthly(source, shape, u, catalogs, currentGiB, newGiB, month, now)
	if err != nil {
		return fail()
	}
	boundAt := c.clock().UTC()
	if boundAt.Before(now) {
		return fail()
	}
	result, err = bindDiskGrowthRetainedCost(source, result, retained, boundAt)
	if err != nil {
		return fail()
	}
	result, err = bindDiskGrowthSecretCost(source, result, secrets, boundAt)
	if err != nil {
		return fail()
	}
	result, err = bindDiskGrowthNATCost(source, result, nat, boundAt)
	finished := c.clock().UTC()
	if err != nil || ctx.Err() != nil || finished.Before(boundAt) || !finished.Before(result.validUntil) || !source.unchanged() {
		return fail()
	}
	return result, nil
}
