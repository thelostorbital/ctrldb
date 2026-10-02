// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// PlannedInfrastructureCost is a read-only compute/disk subtotal for one plan.
// It cannot authorize deployment or stand in for the complete cost forecast.
type PlannedInfrastructureCost struct {
	pricingShape           *deploymentPricingShape
	planHash               string
	inventory              observation.ProvisioningInventory
	costs                  []InfrastructureCost
	observedAt, validUntil time.Time
	subtotal               int64
	document               []byte
}

func (value PlannedInfrastructureCost) JSON() []byte { return bytes.Clone(value.document) }
func (value PlannedInfrastructureCost) FreshFor(plan provision.Plan, at time.Time) bool {
	review, err := plan.Review(at)
	if err != nil || review.Validity != "current" || len(value.document) == 0 || review.DocumentSHA256 != value.planHash || at.Before(value.observedAt) || !at.Before(value.validUntil) || !value.freshPricingBasis(plan, at) {
		return false
	}
	for _, cost := range value.costs {
		if !cost.FreshAt(at) {
			return false
		}
	}
	return len(value.costs) == 4
}

// ObservePlannedInfrastructureCost refreshes the complete deployment inventory
// and Compute catalog. It refuses target/shape drift, partial pricing, overflow,
// expiry or cancellation. All observations share one original deadline.
func (client *ReadClient) ObservePlannedInfrastructureCost(ctx context.Context, plan provision.Plan, seconds int64) (PlannedInfrastructureCost, error) {
	if client == nil || client.clock == nil || client.boundary == nil || ctx == nil || ctx.Err() != nil || seconds < 60 {
		return PlannedInfrastructureCost{}, catalogReadError(ReadFailureInvalid)
	}
	started := client.clock().UTC()
	review, err := plan.Review(started)
	if err != nil || review.Validity != "current" {
		return PlannedInfrastructureCost{}, catalogReadError(ReadFailureInvalid)
	}
	var wire struct {
		Manifest json.RawMessage `json:"manifest"`
	}
	if json.Unmarshal(plan.JSON(), &wire) != nil {
		return PlannedInfrastructureCost{}, catalogReadError(ReadFailureSchema)
	}
	document, err := config.DecodeManifest(wire.Manifest)
	if err != nil {
		return PlannedInfrastructureCost{}, catalogReadError(ReadFailureSchema)
	}
	configuration, err := config.ProvisioningConfigurationFromManifest(document)
	if err != nil {
		return PlannedInfrastructureCost{}, catalogReadError(ReadFailureSchema)
	}
	until := started.Add(client.evidenceTTL)
	if review.ExpiresAt.Before(until) {
		until = review.ExpiresAt
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	inventory, err := client.ObserveProvisioning(ctx, ProvisioningReadRequest{Account: review.Account, Configuration: configuration})
	if err != nil {
		return PlannedInfrastructureCost{}, err
	}
	checked := client.clock().UTC()
	if ctx.Err() != nil || checked.Before(started) || !checked.Before(until) {
		return PlannedInfrastructureCost{}, catalogReadError(ReadFailureInvalid)
	}
	if _, err := plan.InfrastructureUsage(inventory, seconds, checked); err != nil {
		return PlannedInfrastructureCost{}, fmt.Errorf("%w: %w", &ReadError{kind: ReadFailureIdentity, source: "planned infrastructure inventory or usage"}, err)
	}
	catalog, err := client.ObservePricingCatalog(ctx, PricingCatalogRequest{Account: review.Account, Project: configuration.Project(), Region: configuration.Region(), Service: pricing.ComputeCatalogService})
	if err != nil {
		return PlannedInfrastructureCost{}, err
	}
	finished := client.clock().UTC()
	if ctx.Err() != nil || finished.Before(checked) || !finished.Before(until) {
		return PlannedInfrastructureCost{}, catalogReadError(ReadFailureInvalid)
	}
	return bindPlannedInfrastructureCost(plan, inventory, catalog, seconds, finished, until)
}

func bindPlannedInfrastructureCost(plan provision.Plan, inventory observation.ProvisioningInventory, catalog PricingCatalog, seconds int64, at, until time.Time) (PlannedInfrastructureCost, error) {
	return priceInfrastructureCost(plan, inventory, nil, catalog, seconds, at, until)
}

func priceInfrastructureCost(plan provision.Plan, inventory observation.ProvisioningInventory, shape *deploymentPricingShape, catalog PricingCatalog, seconds int64, at, until time.Time) (PlannedInfrastructureCost, error) {
	fail := func() (PlannedInfrastructureCost, error) {
		return PlannedInfrastructureCost{}, catalogReadError(ReadFailureIdentity)
	}
	review, err := plan.Review(at)
	if err != nil || review.Validity != "current" || !at.Before(until) || !catalog.FreshAt(at) || catalog.request.Account != inventory.Account() || catalog.request.Project != inventory.Project() || catalog.request.Region != inventory.Region() || catalog.request.Service != pricing.ComputeCatalogService {
		return fail()
	}
	basis := PlannedInfrastructureCost{planHash: review.DocumentSHA256, inventory: inventory, pricingShape: shape}
	usage, err := basis.infrastructureUsage(plan, seconds, at)
	if err != nil || len(usage) != 4 || (shape != nil && shape.common.projectNumber != catalog.projectNumber) {
		return fail()
	}
	basisUntil := inventory.ValidUntil()
	if shape != nil {
		basisUntil = shape.validUntil
	}
	for _, deadline := range []time.Time{review.ExpiresAt, basisUntil, catalog.validUntil} {
		if deadline.Before(until) {
			until = deadline
		}
	}
	type component struct {
		ResourceID string          `json:"resourceId"`
		Cost       json.RawMessage `json:"cost"`
	}
	components := make([]component, 0, len(usage))
	costs := make([]InfrastructureCost, 0, len(usage))
	total := int64(0)
	for _, item := range usage {
		cost, err := catalog.PriceInfrastructure(item.Usage, at)
		if err != nil {
			return fail()
		}
		amount, err := cost.Micros(at)
		if err != nil || amount < 0 || total > math.MaxInt64-amount {
			return fail()
		}
		total += amount
		costs = append(costs, cost)
		components = append(components, component{item.ResourceID, cost.JSON()})
	}
	encoded, err := json.Marshal(struct {
		Schema                     string          `json:"schema"`
		PlanSHA256                 string          `json:"planSha256"`
		InventoryRevision          string          `json:"inventoryRevision"`
		Scope                      string          `json:"scope"`
		CompleteDeploymentEstimate bool            `json:"completeDeploymentEstimate"`
		Currency                   string          `json:"currency"`
		Seconds                    int64           `json:"seconds"`
		ObservedAt                 time.Time       `json:"observedAt"`
		ValidUntil                 time.Time       `json:"validUntil"`
		SubtotalMicros             int64           `json:"subtotalMicros"`
		Components                 []component     `json:"components"`
		PricingShape               json.RawMessage `json:"pricingShapeObservation,omitempty"`
	}{"PlannedInfrastructureCostV1", review.DocumentSHA256, inventory.Revision(), "compute-and-disks-only", false, "USD", seconds, at, until, total, components, shape.JSON()})
	if err != nil {
		return fail()
	}
	return PlannedInfrastructureCost{pricingShape: shape, planHash: review.DocumentSHA256, inventory: inventory, costs: costs, observedAt: at, validUntil: until, subtotal: total, document: encoded}, nil
}
