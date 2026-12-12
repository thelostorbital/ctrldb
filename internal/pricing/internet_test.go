// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package pricing

import (
	"encoding/json"
	"fmt"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"testing"
)

func internetSKUs(t *testing.T) []map[string]any {
	t.Helper()
	var out []map[string]any
	for i, d := range PremiumInternetDestinations() {
		s := fictionalSKU(t, fmt.Sprintf("AAAA-BBBB-%04d", i))
		s["name"] = ComputeCatalogService + "/skus/" + s["skuId"].(string)
		s["description"] = "Network Internet Data Transfer Out from Fictional Location to " + d
		s["category"] = CatalogCategory{"Compute Engine", "Network", "PremiumInternetEgress", "OnDemand"}
		s["serviceRegions"] = []string{"us-central1"}
		s["geoTaxonomy"] = map[string]any{"type": "REGIONAL", "regions": []string{"us-central1"}}
		s["pricingInfo"].([]any)[0].(map[string]any)["pricingExpression"] = map[string]any{"usageUnit": "GiBy", "baseUnit": "By", "baseUnitConversionFactor": 1 << 30, "tieredRates": []any{map[string]any{"unitPrice": map[string]any{"currencyCode": "USD", "units": "0", "nanos": 230000000}}}}
		out = append(out, s)
	}
	return out
}
func internetCatalog(t *testing.T, skus []map[string]any) Catalog {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"skus": skus})
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseCatalog(ComputeCatalogService, []CatalogPage{{ObservedAt: catalogNow, Response: raw}})
	if err != nil {
		t.Fatal(err)
	}
	return c
}
func TestPremiumInternetRequiresCompleteUnambiguousDestinationRates(t *testing.T) {
	c := internetCatalog(t, internetSKUs(t))
	quotes, err := c.SelectPremiumInternetDestinations("us-central1", catalogNow)
	if err != nil || len(quotes) != 14 {
		t.Fatal("missing route tariffs", err)
	}
	for _, q := range quotes {
		v, err := q.ConservativeMicros("1073741824", "By")
		if err != nil || v != 230000 {
			t.Fatal(v, err)
		}
	}
	for _, region := range []string{"europe-west1", "global", ""} {
		if _, err := c.SelectPremiumInternetDestinations(region, catalogNow); err == nil {
			t.Fatal("foreign source accepted")
		}
	}
	if _, err := c.SelectPremiumInternetDestinations("us-central1", catalogNow.Add(observation.MaxPricingEvidenceLifetime)); err == nil {
		t.Fatal("expired accepted")
	}
	for name, mutate := range map[string]func([]map[string]any) []map[string]any{
		"global source": func(s []map[string]any) []map[string]any {
			s[0]["serviceRegions"] = []string{"global"}
			s[0]["geoTaxonomy"] = map[string]any{"type": "GLOBAL"}
			return s
		},
		"missing":   func(s []map[string]any) []map[string]any { return s[1:] },
		"ambiguous": func(s []map[string]any) []map[string]any { s[1]["description"] = s[0]["description"]; return s },
		"foreign source": func(s []map[string]any) []map[string]any {
			s[0]["description"] = "Network Internet Data Transfer Out from Other Place to Africa"
			return s
		},
		"unknown destination": func(s []map[string]any) []map[string]any {
			s[0]["description"] = "Network Internet Data Transfer Out from Fictional Location to New Area"
			return s
		},
		"legacy fallback": func(s []map[string]any) []map[string]any {
			s[0]["description"] = "Network Internet Data Transfer Out from Fictional Location to APAC"
			return s
		},
		"wrong unit": func(s []map[string]any) []map[string]any {
			s[0]["pricingInfo"].([]any)[0].(map[string]any)["pricingExpression"].(map[string]any)["baseUnit"] = "s"
			return s
		},
		"wrong factor": func(s []map[string]any) []map[string]any {
			s[0]["pricingInfo"].([]any)[0].(map[string]any)["pricingExpression"].(map[string]any)["baseUnitConversionFactor"] = 1
			return s
		},
		"foreign product": func(s []map[string]any) []map[string]any {
			s[0]["category"] = CatalogCategory{"Compute Engine", "Network", "VPNInternetEgress", "OnDemand"}
			return s
		},
		"missing price": func(s []map[string]any) []map[string]any {
			delete(s[0]["pricingInfo"].([]any)[0].(map[string]any)["pricingExpression"].(map[string]any), "tieredRates")
			return s
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := internetCatalog(t, mutate(internetSKUs(t))).SelectPremiumInternetDestinations("us-central1", catalogNow); err == nil {
				t.Fatal("invalid route accepted")
			}
		})
	}
}
