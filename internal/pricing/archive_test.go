// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package pricing

import (
	"github.com/thelostorbital/ctrldb/internal/observation"
	"math"
	"testing"
)

func archiveSKU(t *testing.T, p RegionalArchiveProduct) map[string]any {
	s := storageSKU(t, RegionalStandardCapacity)
	c := s["category"].(CatalogCategory)
	c.ResourceGroup = "ArchiveStorage"
	description, unit, base, factor := "Archive Storage Fictional Region", "GiBy.mo", "By.s", int64(2783138807808000)
	switch p {
	case RegionalArchiveEarlyDelete:
		description += " (Early Delete)"
		unit = "GiBy.d"
		factor = 92771293593600
	case RegionalArchiveClassA, RegionalArchiveClassB, RegionalArchiveRetrieval:
		c.ResourceGroup = "ArchiveOps"
		unit, base, factor = "count", "count", 1
		description = "Regional Archive Class A Operations"
		if p == RegionalArchiveClassB {
			description = "Regional Archive Class B Operations"
		}
		if p == RegionalArchiveRetrieval {
			description, unit, base, factor = "Archive Data Retrieval", "GiBy", "By", 1073741824
		}
		s["serviceRegions"] = []string{"global"}
		s["geoTaxonomy"] = map[string]any{"type": "GLOBAL"}
	}
	s["description"], s["category"] = description, c
	e := s["pricingInfo"].([]any)[0].(map[string]any)["pricingExpression"].(map[string]any)
	e["usageUnit"], e["baseUnit"], e["baseUnitConversionFactor"] = unit, base, factor
	return s
}
func TestArchiveRatesDistinguishCapacityEarlyDeleteOperationsAndRetrieval(t *testing.T) {
	u := RegionalArchiveUsage{Seconds: 2592000, LiveBytes: 1 << 30, ClassAOperations: 3, ClassBOperations: 4, RetrievalBytes: 2 << 30, EarlyDeletedBytes: 1 << 30, EarlyDeleteRemainingSeconds: 86400}
	for p, want := range map[RegionalArchiveProduct]int64{RegionalArchiveCapacity: 1000000, RegionalArchiveClassA: 3000000, RegionalArchiveClassB: 4000000, RegionalArchiveRetrieval: 2000000, RegionalArchiveEarlyDelete: 1000000} {
		q, err := storageCatalog(t, archiveSKU(t, p)).SelectRegionalArchiveStorage(p, "us-central1", catalogNow)
		if err != nil {
			t.Fatal(p, err)
		}
		n, unit, err := u.BaseQuantity(p)
		if err != nil {
			t.Fatal(err)
		}
		amount, err := q.ConservativeMicros(n, unit)
		if err != nil || amount != want {
			t.Fatal(p, amount, err)
		}
		if _, err := storageCatalog(t, archiveSKU(t, p)).SelectRegionalArchiveStorage(p, "us-central1", catalogNow.Add(observation.MaxPricingEvidenceLifetime)); err == nil {
			t.Fatal("expired")
		}
	}
}
func TestArchiveSelectionRejectsOtherClassesAndDimensions(t *testing.T) {
	for _, p := range []RegionalArchiveProduct{RegionalArchiveCapacity, RegionalArchiveEarlyDelete, RegionalArchiveClassA, RegionalArchiveClassB, RegionalArchiveRetrieval} {
		for _, fault := range []string{"wrong unit", "wrong base", "no rate", "foreign region", "publisher", "autoclass", "dual region", "wrong kind", "ambiguous"} {
			t.Run(string(p)+"/"+fault, func(t *testing.T) {
				s := archiveSKU(t, p)
				e := s["pricingInfo"].([]any)[0].(map[string]any)["pricingExpression"].(map[string]any)
				switch fault {
				case "wrong unit":
					e["usageUnit"] = "GB"
				case "wrong base":
					e["baseUnit"] = "GB"
				case "no rate":
					delete(e, "tieredRates")
				case "foreign region":
					s["serviceRegions"] = []string{"us-east1"}
					s["geoTaxonomy"] = map[string]any{"type": "REGIONAL", "regions": []string{"us-east1"}}
				case "publisher":
					s["serviceProviderName"] = "Other"
				case "autoclass":
					s["description"] = "Autoclass " + s["description"].(string)
				case "dual region":
					s["description"] = "Archive Storage Fictional Dual-region"
				case "wrong kind":
					c := s["category"].(CatalogCategory)
					c.ResourceGroup = "Ops"
					s["category"] = c
				}
				skus := []map[string]any{s}
				if fault == "ambiguous" {
					b := archiveSKU(t, p)
					b["skuId"] = "DDDD-EEEE-FFFF"
					b["name"] = StorageCatalogService + "/skus/DDDD-EEEE-FFFF"
					skus = append(skus, b)
				}
				if _, err := storageCatalog(t, skus...).SelectRegionalArchiveStorage(p, "us-central1", catalogNow); err == nil {
					t.Fatal("wrong tariff")
				}
			})
		}
	}
	a, b := archiveSKU(t, RegionalArchiveCapacity), archiveSKU(t, RegionalArchiveEarlyDelete)
	b["skuId"] = "DDDD-EEEE-FFFF"
	b["name"] = StorageCatalogService + "/skus/DDDD-EEEE-FFFF"
	c := storageCatalog(t, a, b)
	for _, p := range []RegionalArchiveProduct{RegionalArchiveCapacity, RegionalArchiveEarlyDelete} {
		if _, err := c.SelectRegionalArchiveStorage(p, "us-central1", catalogNow); err != nil {
			t.Fatal("early/capacity collision", err)
		}
	}
}
func TestArchiveUsageDoesNotInferDeletionOrMultiplyOperations(t *testing.T) {
	u := RegionalArchiveUsage{Seconds: math.MaxInt64, LiveBytes: math.MaxInt64, NoncurrentBytes: math.MaxInt64, SoftDeletedBytes: math.MaxInt64, EarlyDeletedBytes: math.MaxInt64, EarlyDeleteRemainingSeconds: ArchiveMinimumDurationSeconds}
	n, unit, err := u.BaseQuantity(RegionalArchiveCapacity)
	if err != nil || unit != "By.s" || n.String() != "255211775190703847542190723352697503747" {
		t.Fatal(n, err)
	}
	for _, bad := range []RegionalArchiveUsage{{}, {Seconds: 1, LiveBytes: -1}, {Seconds: 1, NoncurrentBytes: -1}, {Seconds: 1, SoftDeletedBytes: -1}, {Seconds: 1, ClassAOperations: -1}, {Seconds: 1, ClassBOperations: -1}, {Seconds: 1, RetrievalBytes: -1}, {Seconds: 1, EarlyDeletedBytes: -1}, {Seconds: 1, EarlyDeleteRemainingSeconds: -1}, {Seconds: 1, EarlyDeleteRemainingSeconds: ArchiveMinimumDurationSeconds + 1}} {
		if _, _, err := bad.BaseQuantity(RegionalArchiveCapacity); err == nil {
			t.Fatal("invalid usage")
		}
	}
	zero := RegionalArchiveUsage{Seconds: 1, EarlyDeletedBytes: 100}
	if n, _, err := zero.BaseQuantity(RegionalArchiveEarlyDelete); err != nil || n.String() != "0" {
		t.Fatal("invented early deletion charge")
	}
	if _, _, err := u.BaseQuantity("unknown"); err == nil {
		t.Fatal("unknown product")
	}
}
