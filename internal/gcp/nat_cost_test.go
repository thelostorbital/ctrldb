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

func natCostCatalog(t *testing.T, mutate func([]map[string]any) []map[string]any) (PricingCatalog, time.Time) {
	t.Helper()
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	var skus []map[string]any
	for _, p := range []struct {
		id, description, usage, base string
		factor                       int64
	}{
		{"32E2-4EFC-EF9F", "Networking Cloud Nat Gateway Uptime", "h", "s", 3600},
		{"8515-9425-D2CE", "Networking Cloud NAT IP Usage", "h", "s", 3600},
		{"015F-5732-FFF0", "Networking Cloud Nat Data Processing", "GiBy", "By", 1073741824},
	} {
		skus = append(skus, map[string]any{"name": pricing.NetworkingCatalogService + "/skus/" + p.id, "skuId": p.id, "description": p.description, "serviceProviderName": "Google", "category": pricing.CatalogCategory{ServiceDisplayName: "Networking", ResourceFamily: "Network", ResourceGroup: "Nat", UsageType: "OnDemand"}, "serviceRegions": []string{"global"}, "geoTaxonomy": map[string]any{"type": "GLOBAL"}, "pricingInfo": []any{map[string]any{"effectiveTime": "2026-09-01T00:00:00Z", "pricingExpression": map[string]any{"usageUnit": p.usage, "baseUnit": p.base, "baseUnitConversionFactor": p.factor, "tieredRates": []any{map[string]any{"unitPrice": map[string]any{"currencyCode": "USD", "units": "1"}}}}}}})
	}
	if mutate != nil {
		skus = mutate(skus)
	}
	raw, err := json.Marshal(map[string]any{"skus": skus})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := pricing.ParseCatalog(pricing.NetworkingCatalogService, []pricing.CatalogPage{{ObservedAt: now, Response: raw}})
	if err != nil {
		t.Fatal(err)
	}
	return PricingCatalog{catalog: parsed, request: PricingCatalogRequest{Account: "operator@example.invalid", Project: "example-project", Region: "us-central1", Service: pricing.NetworkingCatalogService}, projectNumber: "123456789", observedAt: now, validUntil: now.Add(time.Minute)}, now
}
func TestPublicNATCostExactAmountsScopeAndExpiry(t *testing.T) {
	catalog, now := natCostCatalog(t, nil)
	usage := pricing.PublicNATUsage{Seconds: 3600, AssignedVMs: 2, ExternalIPs: 3, InboundBytes: 1073741824, OutboundBytes: 2147483648}
	cost, err := catalog.PricePublicNAT(usage, now)
	if err != nil {
		t.Fatal(err)
	}
	// Fictional $1/VM-hour, $1/IP-hour and $1/GiB: $2+$3+$3.
	if got, err := cost.Micros(now); err != nil || got != 8000000 {
		t.Fatal(got, err)
	}
	var wire struct {
		Usage          pricing.PublicNATUsage
		SubtotalMicros int64
		Excluded       []string
		Components     []struct {
			Quote struct {
				Scope      PricingCatalogRequest
				ValidUntil time.Time
			}
		}
	}
	if err := json.Unmarshal(cost.JSON(), &wire); err != nil {
		t.Fatal(err)
	}
	if wire.Usage != usage || wire.SubtotalMicros != 8000000 || len(wire.Components) != 3 || len(wire.Excluded) != 2 || wire.Excluded[0] != "outbound-network-transfer" || wire.Excluded[1] != "logging" {
		t.Fatal("receipt lost scope or exclusions")
	}
	for _, c := range wire.Components {
		if c.Quote.Scope != catalog.request || !c.Quote.ValidUntil.Equal(catalog.validUntil) {
			t.Fatal("quote scope changed")
		}
	}
	copied := cost.JSON()
	copied[0] = 0
	if !json.Valid(cost.JSON()) {
		t.Fatal("aliased receipt")
	}
	for _, at := range []time.Time{now.Add(-time.Nanosecond), catalog.validUntil} {
		if cost.FreshAt(at) {
			t.Fatal("stale cost fresh")
		}
		if _, err := cost.Micros(at); err == nil {
			t.Fatal("stale amount usable")
		}
		if _, err := catalog.PricePublicNAT(usage, at); err == nil {
			t.Fatal("stale catalog usable")
		}
	}
}
func TestPublicNATCostRoundsEachComponentAndChargesIdleAddress(t *testing.T) {
	catalog, now := natCostCatalog(t, nil)
	for _, tc := range []struct {
		usage pricing.PublicNATUsage
		want  int64
	}{
		{pricing.PublicNATUsage{Seconds: 1, AssignedVMs: 1, ExternalIPs: 1, InboundBytes: 1}, 557},
		{pricing.PublicNATUsage{Seconds: 3600, ExternalIPs: 1}, 1000000},
		{pricing.PublicNATUsage{Seconds: 3600}, 0},
	} {
		cost, err := catalog.PricePublicNAT(tc.usage, now)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := cost.Micros(now); err != nil || got != tc.want {
			t.Fatal(got, tc.want, err)
		}
	}
}
func TestPublicNATCostNoPartialEvidence(t *testing.T) {
	for name, mutate := range map[string]func([]map[string]any) []map[string]any{
		"missing data rate even with zero traffic": func(s []map[string]any) []map[string]any { return s[:2] },
		"changed product":                          func(s []map[string]any) []map[string]any { s[1]["description"] = "Private NAT IP Usage"; return s },
	} {
		t.Run(name, func(t *testing.T) {
			catalog, now := natCostCatalog(t, mutate)
			cost, err := catalog.PricePublicNAT(pricing.PublicNATUsage{Seconds: 1}, now)
			if err == nil || cost.JSON() != nil || cost.FreshAt(now) {
				t.Fatal("partial evidence accepted")
			}
		})
	}
	catalog, now := natCostCatalog(t, nil)
	for _, u := range []pricing.PublicNATUsage{{}, {Seconds: 1, AssignedVMs: 33, ExternalIPs: 1}, {Seconds: math.MaxInt64, AssignedVMs: 32, ExternalIPs: math.MaxInt64}} {
		c, err := catalog.PricePublicNAT(u, now)
		if err == nil || c.JSON() != nil {
			t.Fatal("invalid usage or overflow accepted")
		}
	}
	// Each component fits int64, but their sum does not.
	u := pricing.PublicNATUsage{Seconds: math.MaxInt64 / 1000, AssignedVMs: 2, ExternalIPs: 2}
	if _, err := catalog.PricePublicNAT(u, now); err == nil {
		t.Fatal("subtotal overflow accepted")
	}
	catalog.request.Service = pricing.ComputeCatalogService
	if _, err := catalog.PricePublicNAT(pricing.PublicNATUsage{Seconds: 1}, now); err == nil {
		t.Fatal("foreign catalog accepted")
	}
	if _, err := (PublicNATCost{}).Micros(now); err == nil {
		t.Fatal("zero cost accepted")
	}
}
