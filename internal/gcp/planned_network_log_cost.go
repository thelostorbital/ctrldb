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

// PlannedNetworkLogCost covers explicit network log generation/storage/retention
// assumptions only. It cannot authorize apply or establish a spending cap.
type PlannedNetworkLogCost struct {
	planHash               string
	usage                  pricing.NetworkLogUsage
	quotes                 []PricingQuote
	micros                 int64
	observedAt, validUntil time.Time
	document               []byte
}

func (v PlannedNetworkLogCost) JSON() []byte { return bytes.Clone(v.document) }
func (v PlannedNetworkLogCost) FreshFor(plan provision.Plan, usage pricing.NetworkLogUsage, at time.Time) bool {
	r, err := plan.Review(at)
	if err != nil || r.Validity != "current" || r.DocumentSHA256 != v.planHash || usage != v.usage || len(v.document) == 0 || len(v.quotes) != 3 || at.Before(v.observedAt) || !at.Before(v.validUntil) {
		return false
	}
	for _, q := range v.quotes {
		if !q.FreshAt(at) {
			return false
		}
	}
	return true
}
func (v PlannedNetworkLogCost) Micros(plan provision.Plan, usage pricing.NetworkLogUsage, at time.Time) (int64, error) {
	if !v.FreshFor(plan, usage, at) {
		return 0, catalogReadError(ReadFailureInvalid)
	}
	return v.micros, nil
}

func pricePlannedNetworkLogs(plan provision.Plan, usage pricing.NetworkLogUsage, catalogs map[string]PricingCatalog, at time.Time) (PlannedNetworkLogCost, error) {
	fail := func() (PlannedNetworkLogCost, error) {
		return PlannedNetworkLogCost{}, catalogReadError(ReadFailureInvalid)
	}
	r, err := plan.Review(at)
	if err != nil || r.Validity != "current" {
		return fail()
	}
	profile, err := plannedStorageProfile(plan, "audit", at)
	if err != nil {
		return fail()
	}
	v := PlannedNetworkLogCost{planHash: r.DocumentSHA256, usage: usage, observedAt: at, validUntil: r.ExpiresAt}
	type component struct {
		Product  pricing.NetworkLogProduct `json:"product"`
		Quantity json.Number               `json:"baseQuantity"`
		Unit     string                    `json:"baseUnit"`
		Micros   int64                     `json:"amountMicros"`
		Quote    json.RawMessage           `json:"quote"`
	}
	var components []component
	projectNumber := ""
	for _, product := range []pricing.NetworkLogProduct{pricing.NetworkLogGeneration, pricing.NetworkLogStorage, pricing.NetworkLogRetention} {
		catalog := catalogs[product.Service()]
		if !catalog.FreshAt(at) || catalog.request != (PricingCatalogRequest{Account: r.Account, Project: r.Project, Region: profile.Location, Service: product.Service()}) {
			return fail()
		}
		if projectNumber != "" && projectNumber != catalog.projectNumber {
			return fail()
		}
		projectNumber = catalog.projectNumber
		quantity, unit, err := usage.BaseQuantity(product)
		if err != nil {
			return fail()
		}
		selected, err := catalog.catalog.SelectNetworkLog(product, profile.Location, at)
		if err != nil {
			return PlannedNetworkLogCost{}, catalogReadError(ReadFailureSchema)
		}
		quote := PricingQuote{quote: selected, catalog: catalog}
		amount, err := quote.ConservativeMicros(quantity, unit, at)
		if err != nil || amount < 0 || v.micros > math.MaxInt64-amount {
			return fail()
		}
		v.micros += amount
		v.quotes = append(v.quotes, quote)
		components = append(components, component{product, quantity, unit, amount, quote.JSON()})
		if catalog.validUntil.Before(v.validUntil) {
			v.validUntil = catalog.validUntil
		}
	}
	v.document, err = json.Marshal(struct {
		Schema     string                  `json:"schema"`
		Plan       string                  `json:"planSha256"`
		Complete   bool                    `json:"completeDeploymentEstimate"`
		Scope      string                  `json:"scope"`
		Currency   string                  `json:"currency"`
		Usage      pricing.NetworkLogUsage `json:"usage"`
		Subtotal   int64                   `json:"subtotalMicros"`
		Until      time.Time               `json:"validUntil"`
		Components []component             `json:"components"`
	}{"PlannedNetworkLogCostV1", v.planHash, false, "network-log-generation-storage-retention-only", "USD", usage, v.micros, v.validUntil, components})
	if err != nil {
		return fail()
	}
	return v, nil
}

// ObservePlannedNetworkLogCost reuses the complete catalog reader for
// both services. Missing/expired rates, identity drift and overflow yield no
// partial estimate, even when the corresponding usage forecast is zero.
func (c *ReadClient) ObservePlannedNetworkLogCost(ctx context.Context, plan provision.Plan, usage pricing.NetworkLogUsage) (PlannedNetworkLogCost, error) {
	fail := func() (PlannedNetworkLogCost, error) {
		return PlannedNetworkLogCost{}, catalogReadError(ReadFailureInvalid)
	}
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || c.evidenceTTL <= 0 {
		return fail()
	}
	if _, _, err := usage.BaseQuantity(pricing.NetworkLogGeneration); err != nil {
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
	catalogs := map[string]PricingCatalog{}
	previous := started
	for _, service := range []string{pricing.NetworkingCatalogService, pricing.LoggingCatalogService} {
		catalog, err := c.ObservePricingCatalog(ctx, PricingCatalogRequest{Account: r.Account, Project: r.Project, Region: profile.Location, Service: service})
		if err != nil {
			return PlannedNetworkLogCost{}, err
		}
		now := c.clock().UTC()
		if ctx.Err() != nil || now.Before(previous) || !now.Before(until) {
			return fail()
		}
		previous = now
		if until.Before(catalog.validUntil) {
			catalog.validUntil = until
		}
		catalogs[service] = catalog
	}
	finished := c.clock().UTC()
	if ctx.Err() != nil || finished.Before(previous) || !finished.Before(until) {
		return fail()
	}
	return pricePlannedNetworkLogs(plan, usage, catalogs, finished)
}
