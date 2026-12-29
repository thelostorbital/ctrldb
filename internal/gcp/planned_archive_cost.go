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

// PlannedAuditArchiveCost covers explicit Archive assumptions for the planned
// audit bucket only. It does not predict when lifecycle transitions occur or
// authorize deletion, retention changes, spending or deployment.
type PlannedAuditArchiveCost struct {
	planHash               string
	usage                  pricing.RegionalArchiveUsage
	quotes                 []PricingQuote
	micros                 int64
	observedAt, validUntil time.Time
	document               []byte
}

func (v PlannedAuditArchiveCost) JSON() []byte { return bytes.Clone(v.document) }
func (v PlannedAuditArchiveCost) FreshFor(plan provision.Plan, usage pricing.RegionalArchiveUsage, at time.Time) bool {
	r, err := plan.Review(at)
	if err != nil || r.Validity != "current" || r.DocumentSHA256 != v.planHash || usage != v.usage || len(v.document) == 0 || len(v.quotes) != 5 || at.Before(v.observedAt) || !at.Before(v.validUntil) {
		return false
	}
	for _, q := range v.quotes {
		if !q.FreshAt(at) {
			return false
		}
	}
	return true
}
func (v PlannedAuditArchiveCost) Micros(plan provision.Plan, usage pricing.RegionalArchiveUsage, at time.Time) (int64, error) {
	if !v.FreshFor(plan, usage, at) {
		return 0, catalogReadError(ReadFailureInvalid)
	}
	return v.micros, nil
}
func pricePlannedAuditArchive(plan provision.Plan, usage pricing.RegionalArchiveUsage, catalog PricingCatalog, at time.Time) (PlannedAuditArchiveCost, error) {
	fail := func() (PlannedAuditArchiveCost, error) {
		return PlannedAuditArchiveCost{}, catalogReadError(ReadFailureInvalid)
	}
	r, err := plan.Review(at)
	if err != nil || r.Validity != "current" {
		return fail()
	}
	audit, err := plan.AuditBucketRequest(at)
	if err != nil || audit.RetentionAfterOwnership.ArchiveAfterDays <= 0 {
		return fail()
	}
	profile, err := plannedStorageProfile(plan, "audit", at)
	if err != nil {
		return fail()
	}
	if !catalog.FreshAt(at) || catalog.request != (PricingCatalogRequest{Account: r.Account, Project: r.Project, Region: profile.Location, Service: pricing.StorageCatalogService}) {
		return fail()
	}
	v := PlannedAuditArchiveCost{planHash: r.DocumentSHA256, usage: usage, observedAt: at, validUntil: catalog.validUntil}
	if r.ExpiresAt.Before(v.validUntil) {
		v.validUntil = r.ExpiresAt
	}
	type component struct {
		Product  pricing.RegionalArchiveProduct `json:"product"`
		Quantity json.Number                    `json:"baseQuantity"`
		Unit     string                         `json:"baseUnit"`
		Micros   int64                          `json:"amountMicros"`
		Quote    json.RawMessage                `json:"quote"`
	}
	var components []component
	for _, product := range []pricing.RegionalArchiveProduct{pricing.RegionalArchiveCapacity, pricing.RegionalArchiveClassA, pricing.RegionalArchiveClassB, pricing.RegionalArchiveRetrieval, pricing.RegionalArchiveEarlyDelete} {
		quantity, unit, err := usage.BaseQuantity(product)
		if err != nil {
			return fail()
		}
		selected, err := catalog.catalog.SelectRegionalArchiveStorage(product, profile.Location, at)
		if err != nil {
			return PlannedAuditArchiveCost{}, catalogReadError(ReadFailureSchema)
		}
		quote := PricingQuote{quote: selected, catalog: catalog}
		amount, err := quote.ConservativeMicros(quantity, unit, at)
		if err != nil || amount < 0 || v.micros > math.MaxInt64-amount {
			return fail()
		}
		v.micros += amount
		v.quotes = append(v.quotes, quote)
		components = append(components, component{product, quantity, unit, amount, quote.JSON()})
	}
	v.document, err = json.Marshal(struct {
		Schema     string                       `json:"schema"`
		Plan       string                       `json:"planSha256"`
		Complete   bool                         `json:"completeDeploymentEstimate"`
		Scope      string                       `json:"scope"`
		Currency   string                       `json:"currency"`
		Usage      pricing.RegionalArchiveUsage `json:"usage"`
		Subtotal   int64                        `json:"subtotalMicros"`
		Until      time.Time                    `json:"validUntil"`
		Components []component                  `json:"components"`
	}{"PlannedAuditArchiveCostV1", v.planHash, false, "audit-archive-capacity-operations-retrieval-and-early-delete-only", "USD", usage, v.micros, v.validUntil, components})
	if err != nil {
		return fail()
	}
	return v, nil
}
func (c *ReadClient) ObservePlannedAuditArchiveCost(ctx context.Context, plan provision.Plan, usage pricing.RegionalArchiveUsage) (PlannedAuditArchiveCost, error) {
	fail := func() (PlannedAuditArchiveCost, error) {
		return PlannedAuditArchiveCost{}, catalogReadError(ReadFailureInvalid)
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	if _, _, err := usage.BaseQuantity(pricing.RegionalArchiveCapacity); err != nil {
		return fail()
	}
	started := c.clock().UTC()
	r, err := plan.Review(started)
	if err != nil || r.Validity != "current" {
		return fail()
	}
	profile, err := plannedStorageProfile(plan, "audit", started)
	if err != nil {
		return fail()
	}
	until := started.Add(c.pricingLifetime())
	if r.ExpiresAt.Before(until) {
		until = r.ExpiresAt
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	catalog, err := c.ObservePricingCatalog(ctx, PricingCatalogRequest{Account: r.Account, Project: r.Project, Region: profile.Location, Service: pricing.StorageCatalogService})
	if err != nil {
		return PlannedAuditArchiveCost{}, err
	}
	finished := c.clock().UTC()
	if ctx.Err() != nil || finished.Before(started) || !finished.Before(until) {
		return fail()
	}
	if until.Before(catalog.validUntil) {
		catalog.validUntil = until
	}
	return pricePlannedAuditArchive(plan, usage, catalog, finished)
}
