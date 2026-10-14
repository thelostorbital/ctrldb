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

type growthNetworkUsage struct {
	Logs pricing.NetworkLogUsage
	NAT  pricing.PublicNATUsage
}
type growthNetworkBasis struct {
	sourceSHA, logRegion string
	router               provision.NetworkCreationRequest
	requests             []PricingCatalogRequest
	end                  time.Time
}

func growthNetworkInputs(source *diskGrowthSource, u growthNetworkUsage, month, now time.Time) (growthNetworkBasis, error) {
	fail := func() (growthNetworkBasis, error) { return growthNetworkBasis{}, catalogReadError(ReadFailureInvalid) }
	if source == nil || !source.unchanged() || !iamValidUTC(now) || !iamValidUTC(month) || month.Day() != 1 || month.Hour() != 0 || month.Minute() != 0 || month.Second() != 0 || month.Nanosecond() != 0 {
		return fail()
	}
	end := month.AddDate(0, 1, 0)
	seconds := int64(end.Sub(month) / time.Second)
	if now.Before(month) || !now.Before(end) || now.Before(source.completion.CompletedAt) || u.Logs.Seconds != seconds || u.NAT.Seconds != seconds || u.NAT.AssignedVMs < 1 {
		return fail()
	}
	if _, _, err := u.Logs.BaseQuantity(pricing.NetworkLogGeneration); err != nil {
		return fail()
	}
	if _, _, err := u.NAT.BaseQuantity(pricing.PublicNATGateway); err != nil {
		return fail()
	}
	at := approvedAt(source.approval)
	profile, err := plannedStorageProfile(source.plan, "audit", at)
	if err != nil {
		return fail()
	}
	network, err := source.plan.NetworkRequests(at)
	if err != nil {
		return fail()
	}
	basis := growthNetworkBasis{logRegion: profile.Location, end: end}
	for _, r := range network {
		if r.ResourceID == "router" {
			if basis.router.ResourceID != "" || r.Collection != "routers" || r.Project != source.inputs.Project || r.Region != source.inputs.Region {
				return fail()
			}
			basis.router = r
		}
	}
	if basis.router.ResourceID == "" {
		return fail()
	}
	for _, v := range []struct{ region, service string }{{profile.Location, pricing.NetworkingCatalogService}, {profile.Location, pricing.LoggingCatalogService}, {basis.router.Region, pricing.NetworkingCatalogService}} {
		request := PricingCatalogRequest{Account: source.inputs.Account, Project: source.inputs.Project, Region: v.region, Service: v.service}
		seen := false
		for _, prior := range basis.requests {
			if prior == request {
				seen = true
			}
		}
		if !seen {
			basis.requests = append(basis.requests, request)
		}
	}
	files, err := json.Marshal(source.files)
	if err != nil {
		return fail()
	}
	basis.sourceSHA = backupHash(files)
	return basis, nil
}

// Traffic and allocation counts are explicit assumptions. This component does
// not prove current address allocation, restore concurrency or internet costs.
type diskGrowthNetworkCost struct {
	usage                  growthNetworkUsage
	logQuotes              []PricingQuote
	nat                    PublicNATCost
	logMicros, natMicros   int64
	observedAt, validUntil time.Time
	document               []byte
}

func (v diskGrowthNetworkCost) JSON() []byte { return bytes.Clone(v.document) }
func priceDiskGrowthNetwork(source *diskGrowthSource, u growthNetworkUsage, catalogs map[PricingCatalogRequest]PricingCatalog, month, now time.Time) (diskGrowthNetworkCost, error) {
	fail := func() (diskGrowthNetworkCost, error) {
		return diskGrowthNetworkCost{}, catalogReadError(ReadFailureInvalid)
	}
	basis, err := growthNetworkInputs(source, u, month, now)
	if err != nil || len(catalogs) != len(basis.requests) {
		return fail()
	}
	v := diskGrowthNetworkCost{usage: u, observedAt: now, validUntil: basis.end}
	for _, request := range basis.requests {
		c, ok := catalogs[request]
		if !ok || c.request != request || c.projectNumber != source.number || !c.FreshAt(now) {
			return fail()
		}
		if c.validUntil.Before(v.validUntil) {
			v.validUntil = c.validUntil
		}
	}
	type component struct {
		Product  pricing.NetworkLogProduct
		Quantity json.Number
		Unit     string
		Micros   int64
		Quote    json.RawMessage
	}
	var logs []component
	for _, product := range []pricing.NetworkLogProduct{pricing.NetworkLogGeneration, pricing.NetworkLogStorage, pricing.NetworkLogRetention} {
		c := catalogs[PricingCatalogRequest{Account: source.inputs.Account, Project: source.inputs.Project, Region: basis.logRegion, Service: product.Service()}]
		quantity, unit, err := u.Logs.BaseQuantity(product)
		if err != nil {
			return fail()
		}
		selected, err := c.catalog.SelectNetworkLog(product, basis.logRegion, now)
		if err != nil {
			return fail()
		}
		quote := PricingQuote{selected, c}
		amount, err := quote.ConservativeMicros(quantity, unit, now)
		if err != nil || amount < 0 || v.logMicros > math.MaxInt64-amount {
			return fail()
		}
		v.logMicros += amount
		v.logQuotes = append(v.logQuotes, quote)
		logs = append(logs, component{product, quantity, unit, amount, quote.JSON()})
	}
	c := catalogs[PricingCatalogRequest{Account: source.inputs.Account, Project: source.inputs.Project, Region: basis.router.Region, Service: pricing.NetworkingCatalogService}]
	v.nat, err = c.PricePublicNAT(u.NAT, now)
	if err != nil {
		return fail()
	}
	v.natMicros, err = v.nat.Micros(now)
	if err != nil || v.natMicros < 0 || v.logMicros > math.MaxInt64-v.natMicros {
		return fail()
	}
	v.document, err = json.Marshal(struct {
		Schema, SourceSHA256, ApplyOperationID, ApplyApprovalSHA256, ProjectNumber, Currency string
		Month                                                                                time.Time
		Usage                                                                                growthNetworkUsage
		Router                                                                               provision.NetworkCreationRequest
		NetworkLogMicros, NATMicros                                                          int64
		CompleteDeploymentEstimate                                                           bool
		LogComponents                                                                        []component
		NAT                                                                                  json.RawMessage
		ObservedAt, ValidUntil                                                               time.Time
	}{"DiskGrowthNetworkCostV1", basis.sourceSHA, source.approval.Scope().OperationID, source.approval.Scope().EnvelopeSHA256, source.number, "USD", month, u, basis.router, v.logMicros, v.natMicros, false, logs, v.nat.JSON(), now, v.validUntil})
	if err != nil || !source.unchanged() {
		return fail()
	}
	return v, nil
}
func (c *ReadClient) readDiskGrowthNetworkCost(ctx context.Context, source *diskGrowthSource, u growthNetworkUsage, month time.Time) (diskGrowthNetworkCost, error) {
	fail := func() (diskGrowthNetworkCost, error) {
		return diskGrowthNetworkCost{}, catalogReadError(ReadFailureInvalid)
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	started := c.clock().UTC()
	basis, err := growthNetworkInputs(source, u, month, started)
	if err != nil {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, c.pricingLifetime())
	defer cancel()
	catalogs, err := c.observePricingCatalogs(ctx, basis.requests)
	if err != nil {
		return fail()
	}
	now := c.clock().UTC()
	if ctx.Err() != nil || now.Before(started) {
		return fail()
	}
	result, err := priceDiskGrowthNetwork(source, u, catalogs, month, now)
	finished := c.clock().UTC()
	if err != nil || ctx.Err() != nil || finished.Before(now) || !finished.Before(result.validUntil) || !source.unchanged() {
		return fail()
	}
	return result, nil
}
