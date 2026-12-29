// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package pricing

import (
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"testing"
)

func storageSKU(t *testing.T, product RegionalStorageProduct) map[string]any {
	t.Helper()
	sku := fictionalSKU(t, "AAAA-BBBB-CCCC")
	sku["name"] = StorageCatalogService + "/skus/AAAA-BBBB-CCCC"
	group, description, unit, base := "RegionalStorage", "Standard Storage Fictional Regional", "GiBy.mo", "By.s"
	factor := int64(2783138807808000)
	if product != RegionalStandardCapacity {
		group = "RegionalOps"
		unit = "count"
		base = "count"
		factor = 1
		description = "Regional Standard Class A Operations"
		if product == RegionalStandardClassB {
			description = "Regional Standard Class B Operations"
		}
		sku["serviceRegions"] = []string{"global"}
		sku["geoTaxonomy"] = map[string]any{"type": "GLOBAL"}
	} else {
		sku["serviceRegions"] = []string{"us-central1", "us-east1"}
		sku["geoTaxonomy"] = map[string]any{"type": "MULTI_REGIONAL", "regions": []string{"us-central1", "us-east1"}}
	}
	sku["description"] = description
	sku["category"] = CatalogCategory{ServiceDisplayName: "Cloud Storage", ResourceFamily: "Storage", ResourceGroup: group, UsageType: "OnDemand"}
	sku["pricingInfo"].([]any)[0].(map[string]any)["pricingExpression"] = map[string]any{"usageUnit": unit, "baseUnit": base, "baseUnitConversionFactor": factor, "tieredRates": []any{map[string]any{"startUsageAmount": 0, "unitPrice": map[string]any{"currencyCode": "USD", "units": "0"}}, map[string]any{"startUsageAmount": 5, "unitPrice": map[string]any{"currencyCode": "USD", "units": "1"}}}}
	return sku
}
func storageCatalog(t *testing.T, skus ...map[string]any) Catalog {
	t.Helper()
	values := make([]any, len(skus))
	for i, s := range skus {
		values[i] = s
	}
	catalog, err := ParseCatalog(StorageCatalogService, []CatalogPage{fictionalPage(t, "", "", values...)})
	if err != nil {
		t.Fatal(err)
	}
	return catalog
}
func TestRegionalStandardStorageSelectsCapacityAndOperationsWithoutFreeAllowance(t *testing.T) {
	for _, product := range []RegionalStorageProduct{RegionalStandardCapacity, RegionalStandardClassA, RegionalStandardClassB} {
		c := storageCatalog(t, storageSKU(t, product))
		for _, region := range []string{"us-central1", "us-east1"} {
			q, err := c.SelectRegionalStandardStorage(product, region, catalogNow)
			if err != nil {
				t.Fatal(product, region, err)
			}
			quantity, unit := "1", "count"
			if product == RegionalStandardCapacity {
				quantity = "2783138807808000"
				unit = "By.s"
			}
			if amount, err := q.ConservativeMicros(json.Number(quantity), unit); err != nil || amount != 1000000 {
				t.Fatal("free allowance incorrectly assumed", amount, err)
			}
		}
		if _, err := c.SelectRegionalStandardStorage(product, "us-central1", catalogNow.Add(observation.MaxPricingEvidenceLifetime)); err == nil {
			t.Fatal("expired rate accepted")
		}
	}
	c := storageCatalog(t, storageSKU(t, RegionalStandardCapacity))
	if _, err := c.SelectRegionalStandardStorage(RegionalStandardCapacity, "asia-south1", catalogNow); err == nil {
		t.Fatal("foreign region accepted")
	}
}
func TestRegionalStandardStorageRejectsWrongProductsAndAmbiguity(t *testing.T) {
	for name, mutate := range map[string]func(map[string]any){
		"dual region": func(s map[string]any) {
			c := s["category"].(CatalogCategory)
			c.ResourceGroup = "MultiRegionalStorage"
			s["category"] = c
		},
		"autoclass":       func(s map[string]any) { s["description"] = "Autoclass Standard Storage Fictional" },
		"wrong publisher": func(s map[string]any) { s["serviceProviderName"] = "Fictional vendor" },
		"global capacity": func(s map[string]any) {
			s["serviceRegions"] = []string{"global"}
			s["geoTaxonomy"] = map[string]any{"type": "GLOBAL"}
		},
		"wrong unit": func(s map[string]any) {
			s["pricingInfo"].([]any)[0].(map[string]any)["pricingExpression"].(map[string]any)["usageUnit"] = "GB.mo"
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := storageSKU(t, RegionalStandardCapacity)
			mutate(s)
			if _, err := storageCatalog(t, s).SelectRegionalStandardStorage(RegionalStandardCapacity, "us-central1", catalogNow); err == nil {
				t.Fatal("wrong profile accepted")
			}
		})
	}
	a := storageSKU(t, RegionalStandardCapacity)
	b := storageSKU(t, RegionalStandardCapacity)
	b["skuId"] = "DDDD-EEEE-FFFF"
	b["name"] = StorageCatalogService + "/skus/DDDD-EEEE-FFFF"
	if _, err := storageCatalog(t, a, b).SelectRegionalStandardStorage(RegionalStandardCapacity, "us-central1", catalogNow); err == nil {
		t.Fatal("ambiguous rate selected")
	}
	for _, description := range []string{"Regional HNS Standard Class A Operations", "Regional Autoclass Standard Class A Operations", "Region Standard Tagging Class A Operations", "Dual-Region Standard Class A Operations"} {
		s := storageSKU(t, RegionalStandardClassA)
		s["description"] = description
		if _, err := storageCatalog(t, s).SelectRegionalStandardStorage(RegionalStandardClassA, "us-central1", catalogNow); err == nil {
			t.Fatal("different operation accepted")
		}
	}
	if _, err := (Catalog{}).SelectRegionalStandardStorage("unknown", "us-central1", catalogNow); err == nil {
		t.Fatal("unknown accepted")
	}
}
