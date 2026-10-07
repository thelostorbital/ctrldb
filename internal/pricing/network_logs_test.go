// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package pricing

import (
	"github.com/thelostorbital/ctrldb/internal/observation"
	"math"
	"testing"
)

func networkLogSKU(t *testing.T, p NetworkLogProduct) map[string]any {
	t.Helper()
	s := fictionalSKU(t, "AAAA-BBBB-CCCC")
	description, unit, base := "", "", ""
	factor := int64(1)
	category := CatalogCategory{ServiceDisplayName: "Cloud Logging", ResourceFamily: "ApplicationServices", ResourceGroup: "Logs", UsageType: "OnDemand"}
	switch p {
	case NetworkLogGeneration:
		description, unit, base, factor = "Networking Telemetry", "GiBy", "By", 1<<30
		category = CatalogCategory{ServiceDisplayName: "Networking", ResourceFamily: "Network", ResourceGroup: "VPCFlowLogsGeneration", UsageType: "OnDemand"}
	case NetworkLogStorage:
		description, unit, base, factor = "Vended Logs Storage", "GiBy", "By", 1<<30
	case NetworkLogRetention:
		description, unit, base, factor = "Log Retention cost", "GiBy.mo", "By.s", 2783138807808000
	default:
		t.Fatal("fixture product")
	}
	s["name"] = p.Service() + "/skus/AAAA-BBBB-CCCC"
	s["description"] = description
	s["category"] = category
	s["serviceRegions"] = []string{"global"}
	s["geoTaxonomy"] = map[string]any{"type": "GLOBAL"}
	s["pricingInfo"].([]any)[0].(map[string]any)["pricingExpression"] = map[string]any{"usageUnit": unit, "baseUnit": base, "baseUnitConversionFactor": factor, "tieredRates": []any{map[string]any{"startUsageAmount": 0, "unitPrice": map[string]any{"currencyCode": "USD", "units": "0"}}, map[string]any{"startUsageAmount": 50, "unitPrice": map[string]any{"currencyCode": "USD", "units": "1"}}}}
	return s
}
func networkLogCatalog(t *testing.T, p NetworkLogProduct, skus ...map[string]any) Catalog {
	t.Helper()
	values := make([]any, len(skus))
	for i, s := range skus {
		values[i] = s
	}
	c, err := ParseCatalog(p.Service(), []CatalogPage{fictionalPage(t, "", "", values...)})
	if err != nil {
		t.Fatal(err)
	}
	return c
}
func TestNetworkLogRatesAndQuantities(t *testing.T) {
	u := NetworkLogUsage{Seconds: 2592000, GeneratedBytes: 1 << 30, StoredBytes: 1 << 30, AdditionalRetentionBytes: 1 << 30}
	for _, p := range []NetworkLogProduct{NetworkLogGeneration, NetworkLogStorage, NetworkLogRetention} {
		c := networkLogCatalog(t, p, networkLogSKU(t, p))
		q, err := c.SelectNetworkLog(p, "asia-south1", catalogNow)
		if err != nil {
			t.Fatal(p, err)
		}
		n, unit, err := u.BaseQuantity(p)
		if err != nil {
			t.Fatal(err)
		}
		amount, err := q.ConservativeMicros(n, unit)
		if err != nil || amount != 1000000 {
			t.Fatal("free tier or dimension error", p, amount, err)
		}
		if _, err := c.SelectNetworkLog(p, "asia-south1", catalogNow.Add(observation.MaxPricingEvidenceLifetime)); err == nil {
			t.Fatal("stale rate")
		}
	}
	u.Seconds = math.MaxInt64
	u.AdditionalRetentionBytes = math.MaxInt64
	if n, unit, err := u.BaseQuantity(NetworkLogRetention); err != nil || unit != "By.s" || n.String() != "85070591730234615847396907784232501249" {
		t.Fatal("overflow in retained byte seconds", n, unit, err)
	}
	for _, u := range []NetworkLogUsage{{}, {Seconds: 1, GeneratedBytes: -1}, {Seconds: 1, StoredBytes: -1}, {Seconds: 1, AdditionalRetentionBytes: -1}} {
		if _, _, err := u.BaseQuantity(NetworkLogGeneration); err == nil {
			t.Fatal("invalid usage")
		}
	}
	if _, _, err := (NetworkLogUsage{Seconds: 1}).BaseQuantity("unknown"); err == nil {
		t.Fatal("unknown usage")
	}
}
func TestNetworkLogSelectionRejectsWrongRateAndAmbiguity(t *testing.T) {
	for _, p := range []NetworkLogProduct{NetworkLogGeneration, NetworkLogStorage, NetworkLogRetention} {
		for _, fault := range []string{"description", "publisher", "category", "unit", "base", "region", "regional home"} {
			t.Run(string(p)+"/"+fault, func(t *testing.T) {
				s := networkLogSKU(t, p)
				e := s["pricingInfo"].([]any)[0].(map[string]any)["pricingExpression"].(map[string]any)
				switch fault {
				case "description":
					s["description"] = "Unrelated log storage"
				case "publisher":
					s["serviceProviderName"] = "Fictional vendor"
				case "category":
					c := s["category"].(CatalogCategory)
					c.ResourceGroup = "ParameterManager"
					s["category"] = c
				case "unit":
					e["usageUnit"] = "GB"
				case "base":
					e["baseUnit"] = "requests"
				case "regional home":
					s["serviceRegions"] = []string{"us-central1"}
					s["geoTaxonomy"] = map[string]any{"type": "REGIONAL", "regions": []string{"us-central1"}}
				case "region":
					s["serviceRegions"] = []string{"us-east1"}
					s["geoTaxonomy"] = map[string]any{"type": "REGIONAL", "regions": []string{"us-east1"}}
				}
				if _, err := networkLogCatalog(t, p, s).SelectNetworkLog(p, "us-central1", catalogNow); err == nil {
					t.Fatal("wrong rate admitted")
				}
			})
		}
		a, b := networkLogSKU(t, p), networkLogSKU(t, p)
		b["skuId"] = "DDDD-EEEE-FFFF"
		b["name"] = p.Service() + "/skus/DDDD-EEEE-FFFF"
		if _, err := networkLogCatalog(t, p, a, b).SelectNetworkLog(p, "us-central1", catalogNow); err == nil {
			t.Fatal("ambiguous rate")
		}
	}
	if _, err := (Catalog{}).SelectNetworkLog("unknown", "us-central1", catalogNow); err == nil {
		t.Fatal("unknown product")
	}
}

func TestNetworkLogExclusionsDoNotRemoveGenerationAndCopiesRemainExplicit(t *testing.T) {
	u := NetworkLogUsage{Seconds: 60, GeneratedBytes: 1073741824, StoredBytes: 0}
	n, unit, err := u.BaseQuantity(NetworkLogGeneration)
	if err != nil || n != "1073741824" || unit != "By" {
		t.Fatal("excluded generation vanished", n, unit, err)
	}
	n, _, err = u.BaseQuantity(NetworkLogStorage)
	if err != nil || n != "0" {
		t.Fatal("invented storage", n, err)
	}
	u.StoredBytes = 3 * u.GeneratedBytes
	n, _, err = u.BaseQuantity(NetworkLogStorage)
	if err != nil || n != "3221225472" {
		t.Fatal("lost copies", n, err)
	}
	u.Seconds = 86400
	n, _, err = u.BaseQuantity(NetworkLogGeneration)
	if err != nil || n != "1073741824" {
		t.Fatal("generation multiplied by seconds", n, err)
	}
	for _, p := range []NetworkLogProduct{NetworkLogGeneration, NetworkLogStorage} {
		s := networkLogSKU(t, p)
		s["pricingInfo"].([]any)[0].(map[string]any)["pricingExpression"].(map[string]any)["baseUnitConversionFactor"] = 1000000000
		if _, err := networkLogCatalog(t, p, s).SelectNetworkLog(p, "us-central1", catalogNow); err == nil {
			t.Fatal("decimal bytes accepted")
		}
	}
}
