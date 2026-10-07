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

// StorageForecastCost covers all four saved buckets under explicit assumptions.
// It excludes transfer, replication, other classes and other service charges.
// It cannot authorize deployment or establish a spending cap.
type StorageForecastCost struct {
	growth          []byte
	growthCopyBytes int64
	forecast        []byte
	seconds         int64
	costs           []PlannedStorageCost
	subtotal        int64
	validUntil      time.Time
	document        []byte
}

func (value StorageForecastCost) JSON() []byte { return bytes.Clone(value.document) }
func (value StorageForecastCost) FreshFor(plan provision.Plan, forecast provision.StorageForecast, seconds int64, at time.Time) bool {
	if !forecast.ForPlan(plan, seconds, at) || value.seconds != seconds || len(value.document) == 0 || !bytes.Equal(value.forecast, forecast.JSON()) || !at.Before(value.validUntil) {
		return false
	}
	buckets := forecast.Buckets()
	if len(value.costs) != len(buckets) {
		return false
	}
	for i, bucket := range buckets {
		if !value.costs[i].FreshFor(plan, bucket.ResourceID, bucket.Usage, at) {
			return false
		}
	}
	return true
}
func (value StorageForecastCost) Micros(plan provision.Plan, forecast provision.StorageForecast, seconds int64, at time.Time) (int64, error) {
	if !value.FreshFor(plan, forecast, seconds, at) {
		return 0, catalogReadError(ReadFailureInvalid)
	}
	return value.subtotal, nil
}

// priceStorageForecast preserves each catalog's original region and lifetime.
// A missing region, stale component or overflowing sum yields no partial receipt.
func priceStorageForecast(plan provision.Plan, forecast provision.StorageForecast, seconds int64, catalogs map[string]PricingCatalog, at time.Time) (StorageForecastCost, error) {
	fail := func() (StorageForecastCost, error) {
		return StorageForecastCost{}, catalogReadError(ReadFailureInvalid)
	}
	if !forecast.ForPlan(plan, seconds, at) {
		return fail()
	}
	review, err := plan.Review(at)
	if err != nil {
		return fail()
	}
	value := StorageForecastCost{forecast: forecast.JSON(), seconds: seconds, validUntil: review.ExpiresAt}
	var receipts []json.RawMessage
	for _, bucket := range forecast.Buckets() {
		profile, err := plannedStorageProfile(plan, bucket.ResourceID, at)
		if err != nil {
			return fail()
		}
		cost, err := catalogs[profile.Location].PricePlannedStorage(plan, bucket.ResourceID, bucket.Usage, at)
		if err != nil {
			return StorageForecastCost{}, err
		}
		amount, err := cost.Micros(plan, bucket.ResourceID, bucket.Usage, at)
		if err != nil || amount < 0 || value.subtotal > math.MaxInt64-amount {
			return fail()
		}
		value.subtotal += amount
		value.costs = append(value.costs, cost)
		receipts = append(receipts, cost.JSON())
		if cost.validUntil.Before(value.validUntil) {
			value.validUntil = cost.validUntil
		}
	}
	value.document, err = json.Marshal(struct {
		Schema   string            `json:"schema"`
		Plan     string            `json:"planSha256"`
		Complete bool              `json:"completeDeploymentEstimate"`
		Scope    string            `json:"scope"`
		Currency string            `json:"currency"`
		Seconds  int64             `json:"seconds"`
		Subtotal int64             `json:"subtotalMicros"`
		Until    time.Time         `json:"validUntil"`
		Forecast json.RawMessage   `json:"forecast"`
		Buckets  []json.RawMessage `json:"buckets"`
	}{"StorageForecastCostV1", review.DocumentSHA256, false, "four-bucket-standard-capacity-and-operations", "USD", seconds, value.subtotal, value.validUntil, value.forecast, receipts})
	if err != nil {
		return fail()
	}
	return value, nil
}

// ObserveStorageForecastCost reads each distinct regional catalog once, under a
// common original deadline. Reusing a catalog never changes its region scope.
func (client *ReadClient) ObserveStorageForecastCost(ctx context.Context, plan provision.Plan, forecast provision.StorageForecast, seconds int64) (StorageForecastCost, error) {
	fail := func() (StorageForecastCost, error) {
		return StorageForecastCost{}, catalogReadError(ReadFailureInvalid)
	}
	if client == nil || client.clock == nil || client.boundary == nil || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	started := client.clock().UTC()
	if !forecast.ForPlan(plan, seconds, started) {
		return fail()
	}
	review, err := plan.Review(started)
	if err != nil {
		return fail()
	}
	profiles, err := plan.StorageProfiles(started)
	if err != nil {
		return fail()
	}
	until := started.Add(client.pricingLifetime())
	if review.ExpiresAt.Before(until) {
		until = review.ExpiresAt
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	catalogs := map[string]PricingCatalog{}
	previous := started
	for _, profile := range profiles {
		if _, exists := catalogs[profile.Location]; exists {
			continue
		}
		catalog, err := client.ObservePricingCatalog(ctx, PricingCatalogRequest{Account: review.Account, Project: profile.Project, Region: profile.Location, Service: pricing.StorageCatalogService})
		if err != nil {
			return StorageForecastCost{}, err
		}
		finished := client.clock().UTC()
		if ctx.Err() != nil || finished.Before(previous) || !finished.Before(until) {
			return fail()
		}
		previous = finished
		if until.Before(catalog.validUntil) {
			catalog.validUntil = until
		}
		catalogs[profile.Location] = catalog
	}
	finished := client.clock().UTC()
	if ctx.Err() != nil || finished.Before(previous) || !finished.Before(until) {
		return fail()
	}
	return priceStorageForecast(plan, forecast, seconds, catalogs, finished)
}

// WithBackupGrowth attaches validated workload assumptions without changing
// rates or extending evidence. It can only annotate this fresh opaque result.
func (value StorageForecastCost) WithBackupGrowth(plan provision.Plan, forecast provision.StorageForecast, growth provision.BackupGrowthForecast, seconds, copyBytes int64, at time.Time) (StorageForecastCost, error) {
	if len(value.growth) != 0 || !value.FreshFor(plan, forecast, seconds, at) || !growth.CoveredBy(plan, forecast, seconds, copyBytes, at) {
		return StorageForecastCost{}, catalogReadError(ReadFailureInvalid)
	}
	var wire map[string]json.RawMessage
	if json.Unmarshal(value.document, &wire) != nil || wire == nil {
		return StorageForecastCost{}, catalogReadError(ReadFailureSchema)
	}
	value.growth = growth.JSON()
	value.growthCopyBytes = copyBytes
	wire["backupGrowthForecast"] = value.growth
	raw, err := json.Marshal(wire)
	if err != nil {
		return StorageForecastCost{}, catalogReadError(ReadFailureSchema)
	}
	value.document = raw
	return value, nil
}
func (value StorageForecastCost) FreshForBackupGrowth(plan provision.Plan, forecast provision.StorageForecast, growth provision.BackupGrowthForecast, seconds, copyBytes int64, at time.Time) bool {
	return value.FreshFor(plan, forecast, seconds, at) && growth.CoveredBy(plan, forecast, seconds, copyBytes, at) && bytes.Equal(value.growth, growth.JSON()) && value.growthCopyBytes == copyBytes
}
