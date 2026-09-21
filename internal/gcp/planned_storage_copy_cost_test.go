// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"testing"
	"time"
)

func plannedCopyFixture(t *testing.T) (provision.Plan, PricingCatalog, time.Time) {
	t.Helper()
	plan, catalog, at := plannedStorageFixture(t)
	source, destination, err := plannedStorageCopyProfiles(plan, at)
	if err != nil {
		t.Fatal(err)
	}
	quote, err := catalog.SelectRegionalStandardStorage(pricing.RegionalStandardCapacity, at)
	if err != nil {
		t.Fatal(err)
	}
	var capacity map[string]any
	if err := json.Unmarshal(quote.quote.JSON(), &capacity); err != nil {
		t.Fatal(err)
	}
	capacity["serviceRegions"] = []string{source.Location, destination.Location}
	capacity["geoTaxonomy"] = map[string]any{"type": "MULTI_REGIONAL", "regions": []string{source.Location, destination.Location}}
	var transfer map[string]any
	if err := json.Unmarshal(quote.quote.JSON(), &transfer); err != nil {
		t.Fatal(err)
	}
	transfer["name"] = pricing.StorageCatalogService + "/skus/DDDD-EEEE-FFFF"
	transfer["skuId"] = "DDDD-EEEE-FFFF"
	transfer["description"] = "Network Data Transfer GCP Inter Region within Northern America"
	transfer["category"] = pricing.CatalogCategory{ServiceDisplayName: "Cloud Storage", ResourceFamily: "Network", ResourceGroup: "InterregionEgress", UsageType: "OnDemand"}
	transfer["serviceRegions"] = []string{"global"}
	delete(transfer, "geoTaxonomy")
	expression := transfer["pricingInfo"].([]any)[0].(map[string]any)["pricingExpression"].(map[string]any)
	expression["usageUnit"] = "GiBy"
	expression["baseUnit"] = "By"
	expression["baseUnitConversionFactor"] = 1 << 30
	raw, err := json.Marshal(map[string]any{"skus": []any{capacity, transfer}})
	if err != nil {
		t.Fatal(err)
	}
	catalog.catalog, err = pricing.ParseCatalog(pricing.StorageCatalogService, []pricing.CatalogPage{{ObservedAt: at, Response: raw}})
	if err != nil {
		t.Fatal(err)
	}
	return plan, catalog, at
}
func TestPlannedStorageCopyBindsBothBucketsAndTotalBytes(t *testing.T) {
	plan, catalog, at := plannedCopyFixture(t)
	value, err := catalog.PricePlannedStorageCopy(plan, 3600, 1<<30, at)
	if err != nil {
		t.Fatal(err)
	}
	if amount, err := value.Micros(plan, 3600, 1<<30, at); err != nil || amount != 1000000 {
		t.Fatal("bytes multiplied by duration", amount, err)
	}
	for _, fresh := range []bool{value.FreshFor(plan, 3601, 1<<30, at), value.FreshFor(plan, 3600, 1+(1<<30), at), value.FreshFor(provision.Plan{}, 3600, 1<<30, at), value.FreshFor(plan, 3600, 1<<30, catalog.validUntil), value.FreshFor(plan, 3600, 1<<30, at.Add(-time.Nanosecond))} {
		if fresh {
			t.Fatal("foreign or expired copy estimate accepted")
		}
	}
	if _, err := value.Micros(plan, 3600, 0, at); err == nil {
		t.Fatal("changed forecast usable")
	}
	var receipt struct {
		Complete    bool                           `json:"completeDeploymentEstimate"`
		Source      provision.BucketStorageProfile `json:"sourceBucket"`
		Destination provision.BucketStorageProfile `json:"destinationBucket"`
	}
	if err := json.Unmarshal(value.JSON(), &receipt); err != nil {
		t.Fatal(err)
	}
	source, destination, err := plannedStorageCopyProfiles(plan, at)
	if err != nil || receipt.Complete || receipt.Source != source || receipt.Destination != destination {
		t.Fatal("receipt lost exact route", err)
	}
	copy := value.JSON()
	copy[0] = 0
	if !json.Valid(value.JSON()) {
		t.Fatal("mutable receipt")
	}
	zero, err := catalog.PricePlannedStorageCopy(plan, 3600, 0, at)
	if err != nil {
		t.Fatal(err)
	}
	if amount, err := zero.Micros(plan, 3600, 0, at); err != nil || amount != 0 {
		t.Fatal(amount, err)
	}
	review, err := plan.Review(at)
	if err != nil {
		t.Fatal(err)
	}
	catalog.validUntil = review.ExpiresAt.Add(time.Hour)
	clipped, err := catalog.PricePlannedStorageCopy(plan, 3600, 1<<30, at)
	if err != nil || !clipped.validUntil.Equal(review.ExpiresAt) {
		t.Fatal("plan expiry extended", err)
	}
}
func TestPlannedStorageCopyRejectsForeignScopesAndMissingRate(t *testing.T) {
	plan, catalog, at := plannedCopyFixture(t)
	for _, mutate := range []func(*PricingCatalog){
		func(c *PricingCatalog) { c.request.Region = "us-east1" },
		func(c *PricingCatalog) { c.request.Project = "foreign-project" },
		func(c *PricingCatalog) { c.request.Account = "other@example.invalid" },
		func(c *PricingCatalog) { c.request.Service = pricing.ComputeCatalogService },
		func(c *PricingCatalog) { c.validUntil = at },
		func(c *PricingCatalog) { c.catalog = pricing.Catalog{} },
	} {
		changed := catalog
		mutate(&changed)
		if value, err := changed.PricePlannedStorageCopy(plan, 3600, 0, at); err == nil || value.JSON() != nil {
			t.Fatal("foreign/stale/missing rate accepted even for zero bytes")
		}
	}
	for _, u := range [][2]int64{{0, 0}, {-1, 0}, {3600, -1}} {
		if _, err := catalog.PricePlannedStorageCopy(plan, u[0], u[1], at); err == nil {
			t.Fatal("invalid usage accepted")
		}
	}
	if _, err := (PlannedStorageCopyCost{}).Micros(plan, 3600, 0, at); err == nil {
		t.Fatal("zero evidence accepted")
	}
}
func TestPlannedStorageCopyObserverRefusesInvalidInputs(t *testing.T) {
	if _, err := (*ReadClient)(nil).ObservePlannedStorageCopyCost(context.Background(), provision.Plan{}, 3600, 0); err == nil {
		t.Fatal("nil client accepted")
	}
	client, _, _ := pricingBridgeFixture(t, "exit 91\n")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, c := range []context.Context{nil, ctx, context.Background()} {
		if value, err := client.ObservePlannedStorageCopyCost(c, provision.Plan{}, 3600, 0); err == nil || value.JSON() != nil {
			t.Fatal("invalid read accepted")
		}
	}
}
