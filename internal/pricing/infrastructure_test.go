// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package pricing

import (
	"encoding/json"
	"errors"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"testing"
)

func infrastructureSKU(t *testing.T, product InfrastructureProduct, id string) map[string]any {
	t.Helper()
	sku := fictionalSKU(t, id)
	profile, ok := infrastructureRateProfile(product)
	if !ok {
		t.Fatal("bad fixture")
	}
	sku["name"] = ComputeCatalogService + "/skus/" + id
	sku["category"] = profile.category
	sku["description"] = profile.description
	if profile.prefix {
		sku["description"] = profile.description + "Fictional Location"
	}
	price := sku["pricingInfo"].([]any)[0].(map[string]any)
	price["pricingExpression"] = map[string]any{"usageUnit": profile.usageUnit, "baseUnit": profile.baseUnit, "baseUnitConversionFactor": 1, "tieredRates": []any{map[string]any{"unitPrice": map[string]any{"currencyCode": "USD", "units": "1"}}}}
	return sku
}
func infrastructureCatalog(t *testing.T, skus ...any) Catalog {
	t.Helper()
	catalog, err := ParseCatalog(ComputeCatalogService, []CatalogPage{fictionalPage(t, "", "", skus...)})
	if err != nil {
		t.Fatal(err)
	}
	return catalog
}

func TestInfrastructureRateSelectionExactProfile(t *testing.T) {
	for _, product := range []InfrastructureProduct{E2Core, E2Memory, ZonalBalancedDisk, ZonalSSDDisk, ZonalStandardDisk} {
		t.Run(string(product), func(t *testing.T) {
			sku := infrastructureSKU(t, product, "DDDD-EEEE-FFFF")
			catalog := infrastructureCatalog(t, sku)
			quote, err := catalog.SelectInfrastructure(product, "us-central1", catalogNow)
			if err != nil {
				t.Fatal(err)
			}
			if quote.SKUName() != sku["name"] {
				t.Fatal("wrong SKU")
			}
			profile, _ := infrastructureRateProfile(product)
			value, err := quote.ConservativeMicros(json.Number("1"), profile.baseUnit)
			if err != nil || value != 1000000 {
				t.Fatal(value, err)
			}
			if _, err := catalog.SelectInfrastructure(product, "us-east1", catalogNow); !errors.Is(err, ErrUnpricedSelection) {
				t.Fatal("region fallback", err)
			}
			if _, err := catalog.SelectInfrastructure(product, "us-central1", catalogNow.Add(observation.MaxPricingEvidenceLifetime)); !errors.Is(err, ErrInvalidCatalog) {
				t.Fatal("stale catalog", err)
			}
		})
	}
}

func TestInfrastructureRateSelectionRejectsWrongProducts(t *testing.T) {
	for name, mutate := range map[string]func(map[string]any){
		"custom": func(s map[string]any) { s["description"] = "E2 Custom Instance Core running in Fictional Location" },
		"family": func(s map[string]any) { s["description"] = "N2 Instance Core running in Fictional Location" },
		"spot": func(s map[string]any) {
			c := s["category"].(CatalogCategory)
			c.UsageType = "Preemptible"
			s["category"] = c
		},
		"commitment": func(s map[string]any) {
			c := s["category"].(CatalogCategory)
			c.UsageType = "Commit1Yr"
			s["category"] = c
		},
		"publisher":    func(s map[string]any) { s["serviceProviderName"] = "Fictional Publisher" },
		"empty suffix": func(s map[string]any) { s["description"] = "E2 Instance Core running in " },
	} {
		t.Run(name, func(t *testing.T) {
			sku := infrastructureSKU(t, E2Core, "DDDD-EEEE-FFFF")
			mutate(sku)
			if _, err := infrastructureCatalog(t, sku).SelectInfrastructure(E2Core, "us-central1", catalogNow); !errors.Is(err, ErrUnpricedSelection) {
				t.Fatal(err)
			}
		})
	}
	for _, description := range []string{"Regional Balanced PD Capacity", "Balanced PD Instant Snapshot data storage in Fictional Location", "Balanced PD Capacity extra"} {
		sku := infrastructureSKU(t, ZonalBalancedDisk, "DDDD-EEEE-FFFF")
		sku["description"] = description
		if _, err := infrastructureCatalog(t, sku).SelectInfrastructure(ZonalBalancedDisk, "us-central1", catalogNow); !errors.Is(err, ErrUnpricedSelection) {
			t.Fatal("wrong disk selected", err)
		}
	}
}

func TestInfrastructureRateSelectionRejectsAmbiguityAndUnitDrift(t *testing.T) {
	first := infrastructureSKU(t, E2Core, "DDDD-EEEE-FFFF")
	second := infrastructureSKU(t, E2Core, "1111-2222-3333")
	// Even an invalid duplicate candidate prevents selecting the other row.
	second["pricingInfo"] = []any{}
	if _, err := infrastructureCatalog(t, first, second).SelectInfrastructure(E2Core, "us-central1", catalogNow); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatal("ambiguous price accepted", err)
	}
	price := first["pricingInfo"].([]any)[0].(map[string]any)
	price["pricingExpression"].(map[string]any)["usageUnit"] = "mo"
	if _, err := infrastructureCatalog(t, first).SelectInfrastructure(E2Core, "us-central1", catalogNow); !errors.Is(err, ErrInvalidCatalogExpression) {
		t.Fatal("changed unit accepted", err)
	}
	if _, err := (Catalog{}).SelectInfrastructure(InfrastructureProduct("unknown"), "us-central1", catalogNow); !errors.Is(err, ErrUnpricedSelection) {
		t.Fatal(err)
	}
	// Identical category/description under another catalog cannot satisfy Compute.
	sku := infrastructureSKU(t, E2Core, "DDDD-EEEE-FFFF")
	sku["name"] = fictionalSKUName
	foreign, err := ParseCatalog(fictionalService, []CatalogPage{fictionalPage(t, "", "", sku)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := foreign.SelectInfrastructure(E2Core, "us-central1", catalogNow); !errors.Is(err, ErrUnpricedSelection) {
		t.Fatal("other service accepted", err)
	}
}

func TestInfrastructureRegionalDiskDescription(t *testing.T) {
	for _, product := range []InfrastructureProduct{ZonalBalancedDisk, ZonalSSDDisk, ZonalStandardDisk} {
		sku := infrastructureSKU(t, product, "DDDD-EEEE-FFFF")
		sku["description"] = sku["description"].(string) + " in Fictional Location"
		sku["serviceRegions"] = []string{"europe-west12"}
		sku["geoTaxonomy"] = map[string]any{"type": "REGIONAL", "regions": []string{"europe-west12"}}
		catalog := infrastructureCatalog(t, sku)
		if _, err := catalog.SelectInfrastructure(product, "europe-west12", catalogNow); err != nil {
			t.Fatal(err)
		}
		if _, err := catalog.SelectInfrastructure(product, "us-central1", catalogNow); !errors.Is(err, ErrUnpricedSelection) {
			t.Fatal("location name overrode region metadata", err)
		}
	}
	sku := infrastructureSKU(t, ZonalBalancedDisk, "DDDD-EEEE-FFFF")
	sku["description"] = "Balanced PD Capacity in "
	if _, err := infrastructureCatalog(t, sku).SelectInfrastructure(ZonalBalancedDisk, "us-central1", catalogNow); !errors.Is(err, ErrUnpricedSelection) {
		t.Fatal("empty location suffix", err)
	}
}
