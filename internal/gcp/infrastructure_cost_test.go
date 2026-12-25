// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"encoding/json"
	"math"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/pricing"
)

func componentCatalog(t *testing.T) (PricingCatalog, time.Time) {
	t.Helper()
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	raw := []byte(`{"skus":[{"name":"services/6F81-5844-456A/skus/DDDD-EEEE-FFFF","skuId":"DDDD-EEEE-FFFF","description":"Balanced PD Capacity","serviceProviderName":"Google","category":{"serviceDisplayName":"Compute Engine","resourceFamily":"Storage","resourceGroup":"SSD","usageType":"OnDemand"},"serviceRegions":["us-central1"],"geoTaxonomy":{"type":"REGIONAL","regions":["us-central1"]},"pricingInfo":[{"effectiveTime":"2026-09-01T00:00:00Z","pricingExpression":{"usageUnit":"GiBy.mo","baseUnit":"By.s","baseUnitConversionFactor":2783138807808000,"tieredRates":[{"unitPrice":{"currencyCode":"USD","nanos":100000000}}]}}]}]}`)
	parsed, err := pricing.ParseCatalog(pricing.ComputeCatalogService, []pricing.CatalogPage{{ObservedAt: now, Response: raw}})
	if err != nil {
		t.Fatal(err)
	}
	return PricingCatalog{catalog: parsed, request: PricingCatalogRequest{Account: "operator@example.invalid", Project: "example-project", Region: "us-central1", Service: pricing.ComputeCatalogService}, projectNumber: "123456789", observedAt: now, validUntil: now.Add(time.Minute)}, now
}

func TestInfrastructureCostUsesCatalogMonthAndPreservesEvidence(t *testing.T) {
	catalog, now := componentCatalog(t)
	usage := pricing.InfrastructureUsage{Product: pricing.ZonalBalancedDisk, Capacity: 100, CapacityUnit: "GiB", Seconds: 31 * 24 * 3600}
	cost, err := catalog.PriceInfrastructure(usage, now)
	if err != nil {
		t.Fatal(err)
	}
	// 100 GiB at $0.10 per catalog 720-hour month for 744 hours.
	if got, err := cost.Micros(now); err != nil || got != 10333334 {
		t.Fatal(got, err)
	}
	var wire struct {
		Usage    pricing.InfrastructureUsage `json:"usage"`
		Quantity json.Number                 `json:"baseQuantity"`
		Unit     string                      `json:"baseUnit"`
		Amount   int64                       `json:"amountMicros"`
		Quote    struct {
			Scope      PricingCatalogRequest `json:"scope"`
			ValidUntil time.Time             `json:"validUntil"`
		} `json:"quote"`
	}
	if err := json.Unmarshal(cost.JSON(), &wire); err != nil {
		t.Fatal(err)
	}
	if wire.Usage != usage || wire.Quantity != "287591010140160000" || wire.Unit != "By.s" || wire.Amount != 10333334 || wire.Quote.Scope != catalog.request || !wire.Quote.ValidUntil.Equal(catalog.validUntil) {
		t.Fatal("receipt lost usage or scope")
	}
	encoded := cost.JSON()
	encoded[0] = 0
	if !json.Valid(cost.JSON()) {
		t.Fatal("receipt aliases internal bytes")
	}
	for _, at := range []time.Time{now.Add(-time.Nanosecond), catalog.validUntil, catalog.validUntil.Add(time.Second)} {
		if cost.FreshAt(at) {
			t.Fatal("invalid cost freshness")
		}
		if _, err := cost.Micros(at); err == nil {
			t.Fatal("invalid cost usable")
		}
		if _, err := catalog.PriceInfrastructure(usage, at); err == nil {
			t.Fatal("invalid pricing time accepted")
		}
	}
}

func TestInfrastructureCostRefusesMissingProductsAndOverflow(t *testing.T) {
	catalog, now := componentCatalog(t)
	for _, usage := range []pricing.InfrastructureUsage{
		{}, {Product: pricing.E2Core, Capacity: 2, CapacityUnit: "vCPU", Seconds: 3600},
		{Product: pricing.ZonalBalancedDisk, Capacity: 100, CapacityUnit: "GB", Seconds: 3600},
		{Product: pricing.ZonalBalancedDisk, Capacity: math.MaxInt64, CapacityUnit: "GiB", Seconds: math.MaxInt64},
	} {
		cost, err := catalog.PriceInfrastructure(usage, now)
		if err == nil || cost.JSON() != nil || cost.FreshAt(now) {
			t.Fatal("failed pricing returned usable result")
		}
	}
	if _, err := (InfrastructureCost{}).Micros(now); err == nil {
		t.Fatal("zero cost accepted")
	}
	usage := pricing.InfrastructureUsage{Product: pricing.ZonalBalancedDisk, Capacity: 1, CapacityUnit: "GiB", Seconds: 1}
	cost, err := catalog.PriceInfrastructure(usage, now)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := cost.Micros(now); err != nil || got != 1 {
		t.Fatal("sub-micro cost rounded down", got, err)
	}
}

func TestPublicNATRequiresNetworkingCatalog(t *testing.T) {
	catalog, now := componentCatalog(t)
	if _, err := catalog.SelectPublicNAT(pricing.PublicNATGateway, now); err == nil {
		t.Fatal("compute catalog accepted as Networking")
	}
	if _, err := (PricingCatalog{}).SelectPublicNAT(pricing.PublicNATIP, now); err == nil {
		t.Fatal("zero catalog accepted")
	}
}
