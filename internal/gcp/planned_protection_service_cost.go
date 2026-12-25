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

// PlannedProtectionServiceCost covers explicit Logging and Secret Manager
// assumptions only. It cannot authorize apply or establish a spending cap.
type PlannedProtectionServiceCost struct {
	planHash               string
	usage                  pricing.ProtectionServiceUsage
	quotes                 []PricingQuote
	micros                 int64
	observedAt, validUntil time.Time
	document               []byte
}

func (v PlannedProtectionServiceCost) JSON() []byte { return bytes.Clone(v.document) }

// CoversInitialEscrow checks only the initial recovery-secret replica floor.
// A partial quote may remain useful for display when this check fails. Even a
// true result cannot establish coverage of later versions or admit spending.
func (v PlannedProtectionServiceCost) CoversInitialEscrow(plan provision.Plan, usage pricing.ProtectionServiceUsage, at time.Time) bool {
	minimum, err := plan.InitialEscrowVersionReplicas(at)
	return err == nil && v.FreshFor(plan, usage, at) && usage.ActiveVersionReplicas >= minimum
}

type initialEscrowCostCoverage struct {
	Status  string `json:"status"`
	Minimum *int64 `json:"minimumVersionReplicas,omitempty"`
}

func initialEscrowCoverage(plan provision.Plan, usage pricing.ProtectionServiceUsage, at time.Time) initialEscrowCostCoverage {
	minimum, err := plan.InitialEscrowVersionReplicas(at)
	if err != nil {
		return initialEscrowCostCoverage{Status: "unavailable"}
	}
	status := "covered"
	if usage.ActiveVersionReplicas < minimum {
		status = "insufficient"
	}
	return initialEscrowCostCoverage{Status: status, Minimum: &minimum}
}
func (v PlannedProtectionServiceCost) FreshFor(plan provision.Plan, usage pricing.ProtectionServiceUsage, at time.Time) bool {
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
func (v PlannedProtectionServiceCost) Micros(plan provision.Plan, usage pricing.ProtectionServiceUsage, at time.Time) (int64, error) {
	if !v.FreshFor(plan, usage, at) {
		return 0, catalogReadError(ReadFailureInvalid)
	}
	return v.micros, nil
}

func pricePlannedProtectionServices(plan provision.Plan, usage pricing.ProtectionServiceUsage, catalogs map[string]PricingCatalog, at time.Time) (PlannedProtectionServiceCost, error) {
	fail := func() (PlannedProtectionServiceCost, error) {
		return PlannedProtectionServiceCost{}, catalogReadError(ReadFailureInvalid)
	}
	r, err := plan.Review(at)
	if err != nil || r.Validity != "current" {
		return fail()
	}
	profile, err := plannedStorageProfile(plan, "audit", at)
	if err != nil {
		return fail()
	}
	v := PlannedProtectionServiceCost{planHash: r.DocumentSHA256, usage: usage, observedAt: at, validUntil: r.ExpiresAt}
	type component struct {
		Product  pricing.ProtectionServiceProduct `json:"product"`
		Quantity json.Number                      `json:"baseQuantity"`
		Unit     string                           `json:"baseUnit"`
		Micros   int64                            `json:"amountMicros"`
		Quote    json.RawMessage                  `json:"quote"`
	}
	var components []component
	projectNumber := ""
	for _, product := range []pricing.ProtectionServiceProduct{pricing.LoggingIngestion, pricing.LoggingRetention, pricing.SecretVersionReplicas, pricing.SecretAccessOperations, pricing.SecretRotationNotifications} {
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
		selected, err := catalog.catalog.SelectProtectionService(product, profile.Location, at)
		if err != nil {
			return PlannedProtectionServiceCost{}, catalogReadError(ReadFailureSchema)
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
		Schema        string                         `json:"schema"`
		Plan          string                         `json:"planSha256"`
		Complete      bool                           `json:"completeDeploymentEstimate"`
		Scope         string                         `json:"scope"`
		Currency      string                         `json:"currency"`
		Usage         pricing.ProtectionServiceUsage `json:"usage"`
		Subtotal      int64                          `json:"subtotalMicros"`
		Until         time.Time                      `json:"validUntil"`
		Components    []component                    `json:"components"`
		InitialEscrow initialEscrowCostCoverage      `json:"initialEscrowCoverage"`
	}{"PlannedProtectionServiceCostV1", v.planHash, false, "logging-and-secret-manager-only", "USD", usage, v.micros, v.validUntil, components, initialEscrowCoverage(plan, usage, at)})
	if err != nil {
		return fail()
	}
	return v, nil
}

// ObservePlannedProtectionServiceCost reuses the complete catalog reader for
// both services. Missing/expired rates, identity drift and overflow yield no
// partial estimate, even when the corresponding usage forecast is zero.
func (c *ReadClient) ObservePlannedProtectionServiceCost(ctx context.Context, plan provision.Plan, usage pricing.ProtectionServiceUsage) (PlannedProtectionServiceCost, error) {
	fail := func() (PlannedProtectionServiceCost, error) {
		return PlannedProtectionServiceCost{}, catalogReadError(ReadFailureInvalid)
	}
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || c.evidenceTTL <= 0 {
		return fail()
	}
	if _, _, err := usage.BaseQuantity(pricing.LoggingIngestion); err != nil {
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
	for _, service := range []string{pricing.LoggingCatalogService, pricing.SecretManagerCatalogService} {
		catalog, err := c.ObservePricingCatalog(ctx, PricingCatalogRequest{Account: r.Account, Project: r.Project, Region: profile.Location, Service: service})
		if err != nil {
			return PlannedProtectionServiceCost{}, err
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
	return pricePlannedProtectionServices(plan, usage, catalogs, finished)
}
