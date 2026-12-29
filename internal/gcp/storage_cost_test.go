// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"math"
	"testing"
	"time"
)

func storageCostCatalog(t *testing.T, mutate func([]map[string]any) []map[string]any) (PricingCatalog, time.Time) {
	t.Helper()
	base, at := natCostCatalog(t, nil)
	q, err := base.SelectPublicNAT(pricing.PublicNATGateway, at)
	if err != nil {
		t.Fatal(err)
	}
	var skus []map[string]any
	for i, p := range []struct {
		description, group, unit, base string
		factor                         int64
	}{
		{"Standard Storage Fictional Region", "RegionalStorage", "GiBy.mo", "By.s", 2783138807808000},
		{"Regional Standard Class A Operations", "RegionalOps", "count", "count", 1},
		{"Regional Standard Class B Operations", "RegionalOps", "count", "count", 1},
	} {
		var s map[string]any
		if err := json.Unmarshal(q.quote.JSON(), &s); err != nil {
			t.Fatal(err)
		}
		id := []string{"AAAA-AAAA-AAAA", "BBBB-BBBB-BBBB", "CCCC-CCCC-CCCC"}[i]
		s["name"] = pricing.StorageCatalogService + "/skus/" + id
		s["skuId"] = id
		s["description"] = p.description
		s["category"] = pricing.CatalogCategory{ServiceDisplayName: "Cloud Storage", ResourceFamily: "Storage", ResourceGroup: p.group, UsageType: "OnDemand"}
		if i == 0 {
			s["serviceRegions"] = []string{"us-central1"}
			s["geoTaxonomy"] = map[string]any{"type": "REGIONAL", "regions": []string{"us-central1"}}
		}
		e := s["pricingInfo"].([]any)[0].(map[string]any)["pricingExpression"].(map[string]any)
		e["usageUnit"] = p.unit
		e["baseUnit"] = p.base
		e["baseUnitConversionFactor"] = p.factor
		skus = append(skus, s)
	}
	if mutate != nil {
		skus = mutate(skus)
	}
	raw, err := json.Marshal(map[string]any{"skus": skus})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := pricing.ParseCatalog(pricing.StorageCatalogService, []pricing.CatalogPage{{ObservedAt: at, Response: raw}})
	if err != nil {
		t.Fatal(err)
	}
	base.catalog = parsed
	base.request.Service = pricing.StorageCatalogService
	return base, at
}
func TestRegionalStorageCostRetainedCapacityScopeAndExpiry(t *testing.T) {
	catalog, at := storageCostCatalog(t, nil)
	usage := pricing.RegionalStandardStorageUsage{Seconds: 30 * 24 * 3600, LiveBytes: 1 << 30, NoncurrentBytes: 2 << 30, SoftDeletedBytes: 3 << 30, ClassAOperations: 3, ClassBOperations: 2}
	cost, err := catalog.PriceRegionalStandardStorage(usage, at)
	if err != nil {
		t.Fatal(err)
	}
	// Fictional $1/GiB catalog month and $1/op: 6+3+2 dollars.
	if amount, err := cost.Micros(at); err != nil || amount != 11000000 {
		t.Fatal(amount, err)
	}
	var wire struct {
		Usage      pricing.RegionalStandardStorageUsage
		Excluded   []string
		Components []struct {
			Quote struct {
				Scope      PricingCatalogRequest
				ValidUntil time.Time
			}
		}
	}
	if err := json.Unmarshal(cost.JSON(), &wire); err != nil {
		t.Fatal(err)
	}
	if wire.Usage != usage || len(wire.Excluded) != 4 || len(wire.Components) != 3 {
		t.Fatal("lost assumptions or exclusions")
	}
	for _, c := range wire.Components {
		if c.Quote.Scope != catalog.request || !c.Quote.ValidUntil.Equal(catalog.validUntil) {
			t.Fatal("quote scope changed")
		}
	}
	copied := cost.JSON()
	copied[0] = 0
	if !json.Valid(cost.JSON()) {
		t.Fatal("mutable receipt")
	}
	for _, t0 := range []time.Time{at.Add(-time.Nanosecond), catalog.validUntil} {
		if cost.FreshAt(t0) {
			t.Fatal("expired quote usable")
		}
		if _, err := cost.Micros(t0); err == nil {
			t.Fatal("expired amount usable")
		}
		if _, err := catalog.PriceRegionalStandardStorage(usage, t0); err == nil {
			t.Fatal("stale catalog accepted")
		}
	}
	usage = pricing.RegionalStandardStorageUsage{Seconds: 31 * 24 * 3600, SoftDeletedBytes: 1 << 30}
	cost, err = catalog.PriceRegionalStandardStorage(usage, at)
	if err != nil {
		t.Fatal(err)
	}
	if amount, err := cost.Micros(at); err != nil || amount != 1033334 {
		t.Fatal("month conversion or retained-only charge wrong", amount, err)
	}
}
func TestRegionalStorageCostNoPartialOrOverflow(t *testing.T) {
	catalog, at := storageCostCatalog(t, nil)
	for _, u := range []pricing.RegionalStandardStorageUsage{{}, {Seconds: 1, LiveBytes: -1}, {Seconds: math.MaxInt64, LiveBytes: math.MaxInt64}, {Seconds: 1, ClassAOperations: math.MaxInt64}, {Seconds: 1, ClassAOperations: math.MaxInt64 / 1000000, ClassBOperations: math.MaxInt64 / 1000000}} {
		c, err := catalog.PriceRegionalStandardStorage(u, at)
		if err == nil || c.JSON() != nil || c.FreshAt(at) {
			t.Fatal("invalid or overflowing cost escaped")
		}
	}
	missing, _ := storageCostCatalog(t, func(s []map[string]any) []map[string]any { return s[:2] })
	if _, err := missing.PriceRegionalStandardStorage(pricing.RegionalStandardStorageUsage{Seconds: 1}, at); err == nil {
		t.Fatal("zero usage hid missing rate")
	}
	catalog.request.Service = pricing.ComputeCatalogService
	if _, err := catalog.PriceRegionalStandardStorage(pricing.RegionalStandardStorageUsage{Seconds: 1}, at); err == nil {
		t.Fatal("foreign catalog accepted")
	}
	if _, err := (RegionalStandardStorageCost{}).Micros(at); err == nil {
		t.Fatal("zero cost accepted")
	}
}
func TestRegionalStorageCostRoundsComponentsUpIndividually(t *testing.T) {
	catalog, at := storageCostCatalog(t, func(s []map[string]any) []map[string]any {
		for _, v := range s {
			e := v["pricingInfo"].([]any)[0].(map[string]any)["pricingExpression"].(map[string]any)
			e["tieredRates"] = []any{map[string]any{"unitPrice": map[string]any{"currencyCode": "USD", "units": "0", "nanos": 1}}}
		}
		return s
	})
	cost, err := catalog.PriceRegionalStandardStorage(pricing.RegionalStandardStorageUsage{Seconds: 1, LiveBytes: 1, ClassAOperations: 1, ClassBOperations: 1}, at)
	if err != nil {
		t.Fatal(err)
	}
	if amount, err := cost.Micros(at); err != nil || amount != 3 {
		t.Fatal("component rounded down", amount, err)
	}
}
