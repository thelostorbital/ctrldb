// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package pricing

import (
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"testing"
)

func transferSKU(t *testing.T, description string) map[string]any {
	t.Helper()
	s := storageSKU(t, RegionalStandardClassA)
	s["description"] = description
	delete(s, "geoTaxonomy")
	s["category"] = CatalogCategory{ServiceDisplayName: "Cloud Storage", ResourceFamily: "Network", ResourceGroup: "InterregionEgress", UsageType: "OnDemand"}
	e := s["pricingInfo"].([]any)[0].(map[string]any)["pricingExpression"].(map[string]any)
	e["usageUnit"] = "GiBy"
	e["baseUnit"] = "By"
	e["baseUnitConversionFactor"] = 1 << 30
	return s
}
func TestStorageTransferSelectsBothDirectionsAndNoFreeAllowance(t *testing.T) {
	for _, tc := range []struct {
		source, destination StorageTransferArea
		description         string
	}{
		{StorageNorthernAmerica, StorageNorthernAmerica, "Network Data Transfer GCP Inter Region within Northern America"},
		{StorageNorthernAmerica, StorageEurope, "GCP Storage Data Transfer between Northern America and Europe"},
		{StorageAfrica, StorageNorthernAmerica, "GCP Storage Data Transfer between North America and Africa"},
		{StorageAsia, StorageIndonesia, "GCP Storage Data Transfer between Asia and Indonesia"},
	} {
		c := storageCatalog(t, transferSKU(t, tc.description))
		for _, areas := range [][2]StorageTransferArea{{tc.source, tc.destination}, {tc.destination, tc.source}} {
			q, err := c.SelectInterRegionalStorageTransfer(areas[0], areas[1], "us-central1", catalogNow)
			if err != nil {
				t.Fatal(err)
			}
			if amount, err := q.ConservativeMicros(json.Number("1073741824"), "By"); err != nil || amount != 1000000 {
				t.Fatal("free tier or unit assumption", amount, err)
			}
		}
		if _, err := c.SelectInterRegionalStorageTransfer(tc.source, tc.destination, "us-central1", catalogNow.Add(observation.MaxPricingEvidenceLifetime)); err == nil {
			t.Fatal("expired tariff accepted")
		}
	}
}
func TestStorageTransferRejectsReplicationSubstitutesAndAmbiguity(t *testing.T) {
	for _, description := range []string{
		"Network Data Transfer GCP Replication within Northern America",
		"Networking Traffic GCP Turbo Replication within Northern America",
		"Network Data Transfer GCP Multi-region within Northern America",
		"Rapid Cache Network Data Transfer GCP Multi-region within Northern America",
		"Network Data Transfer GCP Inter Region within Europe",
	} {
		c := storageCatalog(t, transferSKU(t, description))
		if _, err := c.SelectInterRegionalStorageTransfer(StorageNorthernAmerica, StorageNorthernAmerica, "us-central1", catalogNow); err == nil {
			t.Fatal("wrong transfer product selected", description)
		}
	}
	for _, mutate := range []func(map[string]any){
		func(s map[string]any) { s["serviceProviderName"] = "Fictional vendor" },
		func(s map[string]any) {
			s["pricingInfo"].([]any)[0].(map[string]any)["pricingExpression"].(map[string]any)["baseUnitConversionFactor"] = 1000000000
		},
		func(s map[string]any) {
			s["pricingInfo"].([]any)[0].(map[string]any)["pricingExpression"].(map[string]any)["usageUnit"] = "GB"
		},
	} {
		s := transferSKU(t, "Network Data Transfer GCP Inter Region within Northern America")
		mutate(s)
		if _, err := storageCatalog(t, s).SelectInterRegionalStorageTransfer(StorageNorthernAmerica, StorageNorthernAmerica, "us-central1", catalogNow); err == nil {
			t.Fatal("wrong publisher/unit accepted")
		}
	}
	a := transferSKU(t, "GCP Storage Data Transfer between Northern America and Europe")
	b := transferSKU(t, "GCP Storage Data Transfer between Europe and Northern America")
	b["skuId"] = "DDDD-EEEE-FFFF"
	b["name"] = StorageCatalogService + "/skus/DDDD-EEEE-FFFF"
	c := storageCatalog(t, a, b)
	if _, err := c.SelectInterRegionalStorageTransfer(StorageEurope, StorageNorthernAmerica, "us-central1", catalogNow); err == nil {
		t.Fatal("ambiguous rate accepted")
	}
	for _, area := range []StorageTransferArea{"", "north america", "us-central1"} {
		if _, err := c.SelectInterRegionalStorageTransfer(area, StorageEurope, "us-central1", catalogNow); err == nil {
			t.Fatal("invalid area accepted")
		}
	}
}

func TestStorageTransferMissingGeographyRequiresExactGlobalProduct(t *testing.T) {
	for _, mutate := range []func(map[string]any){
		func(s map[string]any) { s["serviceRegions"] = []string{} },
		func(s map[string]any) { s["serviceRegions"] = []string{"us-central1"} },
		func(s map[string]any) { s["serviceRegions"] = []string{"global", "us-central1"} },
		func(s map[string]any) { s["geoTaxonomy"] = map[string]any{"regions": []string{"us-central1"}} },
		func(s map[string]any) { s["geoTaxonomy"] = map[string]any{"type": "UNKNOWN"} },
		func(s map[string]any) {
			s["geoTaxonomy"] = map[string]any{"type": "REGIONAL", "regions": []string{"europe-west1"}}
		},
		func(s map[string]any) {
			s["category"] = CatalogCategory{ServiceDisplayName: "Cloud Storage", ResourceFamily: "Storage", ResourceGroup: "RegionalStorage", UsageType: "OnDemand"}
		},
	} {
		s := transferSKU(t, "Network Data Transfer GCP Inter Region within Northern America")
		mutate(s)
		c := storageCatalog(t, s)
		if _, err := c.Select(s["name"].(string), "us-central1", s["category"].(CatalogCategory), catalogNow); err == nil {
			t.Fatal("missing/contradictory geography accepted")
		}
	}
}

func TestStorageTransferGlobalAvailabilityRetainsExplicitGeography(t *testing.T) {
	s := transferSKU(t, "GCP Storage Data Transfer between North America and Africa")
	s["geoTaxonomy"] = map[string]any{"type": "MULTI_REGIONAL", "regions": []string{"us-central1", "us-east1"}}
	c := storageCatalog(t, s)
	if _, err := c.SelectInterRegionalStorageTransfer(StorageNorthernAmerica, StorageAfrica, "us-central1", catalogNow); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SelectInterRegionalStorageTransfer(StorageAfrica, StorageNorthernAmerica, "africa-south1", catalogNow); err == nil {
		t.Fatal("explicit geographic restriction discarded")
	}
}
