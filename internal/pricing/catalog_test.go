// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package pricing

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"strings"
	"testing"
	"time"
)

const fictionalService = "services/AAAA-BBBB-CCCC"
const fictionalSKUName = fictionalService + "/skus/DDDD-EEEE-FFFF"

var fictionalCategory = CatalogCategory{ServiceDisplayName: "Fictional Service", ResourceFamily: "Storage", ResourceGroup: "FictionalDisk", UsageType: "OnDemand"}
var catalogNow = time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)

func fictionalSKU(t *testing.T, id string) map[string]any {
	t.Helper()
	return map[string]any{
		"name": fictionalService + "/skus/" + id, "skuId": id, "description": "Synthetic fixture, not provider pricing",
		"category": fictionalCategory, "serviceProviderName": "Google",
		"serviceRegions": []string{"us-central1"}, "geoTaxonomy": map[string]any{"type": "REGIONAL", "regions": []string{"us-central1"}},
		"pricingInfo": []any{map[string]any{"effectiveTime": catalogNow.Add(-time.Hour).Format(time.RFC3339Nano),
			"pricingExpression": json.RawMessage(fictionalCatalogExpression), "currencyConversionRate": 1,
			"aggregationInfo": map[string]any{"aggregationLevel": "ACCOUNT", "aggregationInterval": "MONTHLY", "aggregationCount": 1}}},
	}
}
func catalogEncoded(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
func fictionalPage(t *testing.T, token, next string, skus ...any) CatalogPage {
	t.Helper()
	if skus == nil {
		skus = []any{}
	}
	return CatalogPage{RequestedToken: token, ObservedAt: catalogNow, Response: catalogEncoded(t, map[string]any{"skus": skus, "nextPageToken": next})}
}
func catalogFromSKU(t *testing.T, sku map[string]any) Catalog {
	t.Helper()
	catalog, err := ParseCatalog(fictionalService, []CatalogPage{fictionalPage(t, "", "", sku)})
	if err != nil {
		t.Fatal(err)
	}
	return catalog
}

func TestCatalogCompletePagesAndExactQuote(t *testing.T) {
	sku := fictionalSKU(t, "DDDD-EEEE-FFFF")
	pages := []CatalogPage{
		fictionalPage(t, "", "next-1", fictionalSKU(t, "1111-2222-3333")),
		fictionalPage(t, "next-1", "next-2"),
		fictionalPage(t, "next-2", "", sku),
	}
	catalog, err := ParseCatalog(fictionalService, pages)
	if err != nil {
		t.Fatal(err)
	}
	quote, err := catalog.Select(fictionalSKUName, "us-central1", fictionalCategory, catalogNow)
	if err != nil {
		t.Fatal(err)
	}
	cost, err := quote.ConservativeMicros("3865470566400", "By.s")
	if err != nil || cost != 1235 {
		t.Fatalf("got %d, %v", cost, err)
	}
	hash := sha256.Sum256(catalogEncoded(t, sku))
	if quote.SKUName() != fictionalSKUName || quote.Revision() != hex.EncodeToString(hash[:]) || !quote.EffectiveTime().Equal(catalogNow.Add(-time.Hour)) {
		t.Fatal("quote identity changed")
	}
	// Neither input bytes nor returned evidence can change a selected quote.
	for index := range pages[2].Response {
		pages[2].Response[index] = 0
	}
	encoded := quote.JSON()
	encoded[0] = 0
	if !json.Valid(quote.JSON()) {
		t.Fatal("quote evidence aliased")
	}
	again, err := catalog.Select(fictionalSKUName, "us-central1", fictionalCategory, catalogNow)
	if err != nil || again.Revision() != quote.Revision() {
		t.Fatal("catalog aliased")
	}
}

func TestCatalogRejectsIncompleteOrAmbiguousPages(t *testing.T) {
	first := fictionalPage(t, "", "next", fictionalSKU(t, "DDDD-EEEE-FFFF"))
	last := fictionalPage(t, "next", "", fictionalSKU(t, "1111-2222-3333"))
	cases := map[string][]CatalogPage{
		"empty": {}, "missing last": {first}, "wrong first token": {last},
		"wrong next token":       {first, fictionalPage(t, "other", "")},
		"loop":                   {first, fictionalPage(t, "next", "next"), last},
		"extra after terminal":   {fictionalPage(t, "", ""), fictionalPage(t, "", "")},
		"duplicate across pages": {first, fictionalPage(t, "next", "", fictionalSKU(t, "DDDD-EEEE-FFFF"))},
		"duplicate within page":  {fictionalPage(t, "", "", fictionalSKU(t, "DDDD-EEEE-FFFF"), fictionalSKU(t, "DDDD-EEEE-FFFF"))},
		"null":                   {{Response: []byte("null")}}, "unknown": {{Response: []byte(`{"skus":[],"warning":"truncated"}`)}},
		"duplicate key":   {{Response: []byte(`{"skus":[],"skus":[]}`)}},
		"case folded":     {{Response: []byte(`{"SKUs":[]}`)}},
		"trailing":        {{Response: []byte(`{"skus":[]} {}`)}},
		"null skus":       {{Response: []byte(`{"skus":null}`)}},
		"oversized":       {{Response: bytes.Repeat([]byte(" "), (16<<20)+1)}},
		"oversized token": {fictionalPage(t, "", strings.Repeat("x", 4097))},
		"control token":   {fictionalPage(t, "", "next\n")},
	}
	for name, pages := range cases {
		for index := range pages {
			if pages[index].ObservedAt.IsZero() {
				pages[index].ObservedAt = catalogNow
			}
		}
		t.Run(name, func(t *testing.T) {
			if _, err := ParseCatalog(fictionalService, pages); !errors.Is(err, ErrInvalidCatalog) {
				t.Fatalf("got %v", err)
			}
		})
	}
	if _, err := ParseCatalog("services/invalid", []CatalogPage{fictionalPage(t, "", "")}); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatal(err)
	}
	for _, field := range []string{"name", "skuId", "serviceProviderName"} {
		sku := fictionalSKU(t, "DDDD-EEEE-FFFF")
		sku[field] = ""
		if _, err := ParseCatalog(fictionalService, []CatalogPage{fictionalPage(t, "", "", sku)}); !errors.Is(err, ErrInvalidCatalog) {
			t.Fatalf("%s: %v", field, err)
		}
	}
}

func TestCatalogRejectsUnusableSelectedSKU(t *testing.T) {
	cases := map[string]func(map[string]any, map[string]any){
		"third-party selected": func(s, p map[string]any) { s["serviceProviderName"] = "Fictional Publisher" },
		"unknown geography":    func(s, p map[string]any) { s["geoTaxonomy"] = map[string]any{"type": "TYPE_UNSPECIFIED"} },
		"wrong service region": func(s, p map[string]any) { s["serviceRegions"] = []string{"us-east1"} },
		"wrong taxonomy region": func(s, p map[string]any) {
			s["geoTaxonomy"] = map[string]any{"type": "REGIONAL", "regions": []string{"us-east1"}}
		},
		"duplicate regions": func(s, p map[string]any) { s["serviceRegions"] = []string{"us-central1", "us-central1"} },
		"global contradictory": func(s, p map[string]any) {
			s["geoTaxonomy"] = map[string]any{"type": "GLOBAL", "regions": []string{"us-central1"}}
		},
		"unknown aggregation": func(s, p map[string]any) {
			p["aggregationInfo"] = map[string]any{"aggregationLevel": "UNRECOGNIZED", "aggregationInterval": "MONTHLY", "aggregationCount": 1}
		},
		"empty aggregation": func(s, p map[string]any) { p["aggregationInfo"] = map[string]any{} },
		"zero aggregation":  func(s, p map[string]any) { p["aggregationInfo"].(map[string]any)["aggregationCount"] = 0 },
		"overflow aggregation": func(s, p map[string]any) {
			p["aggregationInfo"].(map[string]any)["aggregationCount"] = int64(2147483648)
		},
		"conversion":        func(s, p map[string]any) { p["currencyConversionRate"] = 1.1 },
		"string conversion": func(s, p map[string]any) { p["currencyConversionRate"] = "1" },
		"future": func(s, p map[string]any) {
			p["effectiveTime"] = catalogNow.Add(time.Nanosecond).Format(time.RFC3339Nano)
		},

		"missing time":        func(s, p map[string]any) { delete(p, "effectiveTime") },
		"bad expression":      func(s, p map[string]any) { p["pricingExpression"] = map[string]any{} },
		"no price":            func(s, p map[string]any) { s["pricingInfo"] = []any{} },
		"historical timeline": func(s, p map[string]any) { s["pricingInfo"] = []any{p, p} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			sku := fictionalSKU(t, "DDDD-EEEE-FFFF")
			price := sku["pricingInfo"].([]any)[0].(map[string]any)
			mutate(sku, price)
			catalog := catalogFromSKU(t, sku)
			if _, err := catalog.Select(fictionalSKUName, "us-central1", fictionalCategory, catalogNow); err == nil {
				t.Fatal("unsafe price accepted")
			}
		})
	}
}

func TestCatalogSelectionConstraintsAndBoundaries(t *testing.T) {
	catalog := catalogFromSKU(t, fictionalSKU(t, "DDDD-EEEE-FFFF"))
	for _, tc := range []struct {
		name, region string
		category     CatalogCategory
		at           time.Time
	}{
		{fictionalService + "/skus/0000-0000-0000", "us-central1", fictionalCategory, catalogNow},
		{fictionalSKUName, "us-east1", fictionalCategory, catalogNow},
		{fictionalSKUName, "global", fictionalCategory, catalogNow},
		{fictionalSKUName, "us-central1", CatalogCategory{}, catalogNow},
		{fictionalSKUName, "us-central1", fictionalCategory, time.Time{}},
	} {
		if _, err := catalog.Select(tc.name, tc.region, tc.category, tc.at); !errors.Is(err, ErrInvalidCatalog) {
			t.Fatal(err)
		}
	}
	category := fictionalCategory
	category.UsageType = "Commit1Yr"
	if _, err := catalog.Select(fictionalSKUName, "us-central1", category, catalogNow); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatal(err)
	}
	for _, age := range []time.Duration{0, 12 * time.Hour, 48 * time.Hour} {
		sku := fictionalSKU(t, "DDDD-EEEE-FFFF")
		price := sku["pricingInfo"].([]any)[0].(map[string]any)
		price["effectiveTime"] = catalogNow.Add(-age).Format(time.RFC3339Nano)
		delete(price, "currencyConversionRate")
		delete(price, "aggregationInfo")
		if _, err := catalogFromSKU(t, sku).Select(fictionalSKUName, "us-central1", fictionalCategory, catalogNow); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCatalogGlobalAndMultiRegionSelection(t *testing.T) {
	for _, global := range []bool{false, true} {
		sku := fictionalSKU(t, "DDDD-EEEE-FFFF")
		if global {
			sku["serviceRegions"] = []string{"global"}
			sku["geoTaxonomy"] = map[string]any{"type": "GLOBAL"}
		} else {
			regions := []string{"us-central1", "us-east1"}
			sku["serviceRegions"] = regions
			sku["geoTaxonomy"] = map[string]any{"type": "MULTI_REGIONAL", "regions": regions}
		}
		catalog := catalogFromSKU(t, sku)
		if _, err := catalog.Select(fictionalSKUName, "us-east1", fictionalCategory, catalogNow); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := (Catalog{}).Select(fictionalSKUName, "us-central1", fictionalCategory, catalogNow); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatal(err)
	}
	if _, err := (CatalogQuote{}).ConservativeMicros("1", "h"); !errors.Is(err, ErrInvalidCatalogExpression) {
		t.Fatal(err)
	}
}

func TestCatalogObservationFreshness(t *testing.T) {
	page := fictionalPage(t, "", "", fictionalSKU(t, "DDDD-EEEE-FFFF"))
	catalog, err := ParseCatalog(fictionalService, []CatalogPage{page})
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Time{catalogNow.Add(-time.Nanosecond), catalogNow.Add(observation.MaxPricingEvidenceLifetime)} {
		if _, err := catalog.Select(fictionalSKUName, "us-central1", fictionalCategory, at); !errors.Is(err, ErrInvalidCatalog) {
			t.Fatal(err)
		}
	}
	if _, err := catalog.Select(fictionalSKUName, "us-central1", fictionalCategory, catalogNow.Add(observation.MaxPricingEvidenceLifetime-time.Nanosecond)); err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Time{time.Time{}, catalogNow.In(time.FixedZone("non-UTC", 3600))} {
		changed := page
		changed.ObservedAt = at
		if _, err := ParseCatalog(fictionalService, []CatalogPage{changed}); !errors.Is(err, ErrInvalidCatalog) {
			t.Fatal(err)
		}
	}
	first := fictionalPage(t, "", "next")
	second := fictionalPage(t, "next", "", fictionalSKU(t, "DDDD-EEEE-FFFF"))
	for _, at := range []time.Time{catalogNow.Add(-time.Nanosecond), catalogNow.Add(observation.MaxPricingEvidenceLifetime)} {
		second.ObservedAt = at
		if _, err := ParseCatalog(fictionalService, []CatalogPage{first, second}); !errors.Is(err, ErrInvalidCatalog) {
			t.Fatal(err)
		}
	}
}

func TestCatalogGlobalExplicitLocations(t *testing.T) {
	for _, tc := range []struct {
		locations []string
		want      bool
	}{
		{[]string{"us-central1", "us-east1", "us", "eu"}, true},
		{[]string{"us-east1", "global", "us"}, true},
		{[]string{"us-east1", "us"}, false},
		{[]string{"us-central1", "us-central1"}, false},
		{[]string{"us-central1", "INVALID"}, false},
	} {
		sku := fictionalSKU(t, "DDDD-EEEE-FFFF")
		sku["serviceRegions"] = tc.locations
		sku["geoTaxonomy"] = map[string]any{"type": "GLOBAL"}
		_, err := catalogFromSKU(t, sku).Select(fictionalSKUName, "us-central1", fictionalCategory, catalogNow)
		if (err == nil) != tc.want {
			t.Fatalf("locations %v: %v", tc.locations, err)
		}
	}
}

func TestCatalogPreservesUnselectedPublisherSKUs(t *testing.T) {
	thirdParty := fictionalSKU(t, "1111-2222-3333")
	thirdParty["serviceProviderName"] = "Fictional Publisher"
	google := fictionalSKU(t, "DDDD-EEEE-FFFF")
	catalog, err := ParseCatalog(fictionalService, []CatalogPage{fictionalPage(t, "", "", thirdParty, google)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := catalog.Select(fictionalSKUName, "us-central1", fictionalCategory, catalogNow); err != nil {
		t.Fatal(err)
	}
	if _, err := catalog.Select(fictionalService+"/skus/1111-2222-3333", "us-central1", fictionalCategory, catalogNow); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatal("third-party infrastructure rate accepted")
	}
}
