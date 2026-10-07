// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package pricing

import (
	"github.com/thelostorbital/ctrldb/internal/observation"
	"testing"
)

func natSKU(t *testing.T, product PublicNATProduct) map[string]any {
	t.Helper()
	profile, ok := publicNATProfile(product)
	if !ok {
		t.Fatal("bad test product")
	}
	sku := fictionalSKU(t, profile.id)
	sku["name"] = NetworkingCatalogService + "/skus/" + profile.id
	sku["description"] = profile.description
	sku["category"] = CatalogCategory{ServiceDisplayName: "Networking", ResourceFamily: "Network", ResourceGroup: "Nat", UsageType: "OnDemand"}
	sku["serviceRegions"] = []string{"global"}
	sku["geoTaxonomy"] = map[string]any{"type": "GLOBAL"}
	price := sku["pricingInfo"].([]any)[0].(map[string]any)
	price["pricingExpression"] = map[string]any{"usageUnit": profile.usageUnit, "baseUnit": profile.baseUnit, "baseUnitConversionFactor": 1, "tieredRates": []any{map[string]any{"unitPrice": map[string]any{"currencyCode": "USD", "units": "1"}}}}

	return sku
}
func natCatalog(t *testing.T, sku map[string]any) Catalog {
	t.Helper()
	catalog, err := ParseCatalog(NetworkingCatalogService, []CatalogPage{fictionalPage(t, "", "", sku)})
	if err != nil {
		t.Fatal(err)
	}
	return catalog
}
func TestPublicNATExactPublishedProducts(t *testing.T) {
	for _, product := range []PublicNATProduct{PublicNATGateway, PublicNATIP, PublicNATData} {
		sku := natSKU(t, product)
		catalog := natCatalog(t, sku)
		for _, region := range []string{"us-central1", "asia-south1", "europe-west12"} {
			quote, err := catalog.SelectPublicNAT(product, region, catalogNow)
			if err != nil || quote.SKUName() != sku["name"] {
				t.Fatal(product, region, err)
			}
		}
		if _, err := catalog.SelectPublicNAT(product, "us-central1", catalogNow.Add(observation.MaxPricingEvidenceLifetime)); err == nil {
			t.Fatal("expired rate accepted")
		}
	}
}
func TestPublicNATRejectsDriftAndForeignProducts(t *testing.T) {
	for name, mutate := range map[string]func(map[string]any){
		"private nat": func(s map[string]any) { s["description"] = "Networking Private Nat Gateway Uptime" },
		"publisher":   func(s map[string]any) { s["serviceProviderName"] = "Fictional Publisher" },
		"category": func(s map[string]any) {
			c := s["category"].(CatalogCategory)
			c.ResourceGroup = "IpAddress"
			s["category"] = c
		},
		"unit": func(s map[string]any) {
			s["pricingInfo"].([]any)[0].(map[string]any)["pricingExpression"].(map[string]any)["usageUnit"] = "mo"
		},
		"identity": func(s map[string]any) {
			s["skuId"] = "AAAA-BBBB-CCCC"
			s["name"] = NetworkingCatalogService + "/skus/AAAA-BBBB-CCCC"
		},
	} {
		t.Run(name, func(t *testing.T) {
			sku := natSKU(t, PublicNATGateway)
			mutate(sku)
			if _, err := natCatalog(t, sku).SelectPublicNAT(PublicNATGateway, "us-central1", catalogNow); err == nil {
				t.Fatal("drift accepted")
			}
		})
	}
	if _, err := (Catalog{}).SelectPublicNAT(PublicNATProduct("unknown"), "us-central1", catalogNow); err == nil {
		t.Fatal("unknown accepted")
	}
}
