// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package pricing

import (
	"github.com/thelostorbital/ctrldb/internal/observation"
	"math"
	"testing"
)

func protectionSKU(t *testing.T, p ProtectionServiceProduct) map[string]any {
	t.Helper()
	s := fictionalSKU(t, "AAAA-BBBB-CCCC")
	description, unit, base := "", "", ""
	factor := int64(1)
	switch p {
	case LoggingIngestion:
		description, unit, base, factor = "Log Storage cost", "GiBy", "By", 1073741824
	case LoggingRetention:
		description, unit, base, factor = "Log Retention cost", "GiBy.mo", "By.s", 2783138807808000
	case SecretVersionReplicas:
		description, unit, base, factor = "Secret version replica storage", "mo", "s", 2592000
	case SecretAccessOperations:
		description, unit, base = "Secret access operations", "count", "count"
	case SecretRotationNotifications:
		description, unit, base = "Secret rotate operations", "count", "count"
	default:
		t.Fatal("fixture product")
	}
	category := CatalogCategory{ServiceDisplayName: "Secret Manager", ResourceFamily: "ApplicationServices", ResourceGroup: "SecretManager", UsageType: "OnDemand"}
	if p.Service() == LoggingCatalogService {
		category.ServiceDisplayName = "Cloud Logging"
		category.ResourceGroup = "Logs"
	}
	s["name"] = p.Service() + "/skus/AAAA-BBBB-CCCC"
	s["description"] = description
	s["category"] = category
	s["serviceRegions"] = []string{"global"}
	s["geoTaxonomy"] = map[string]any{"type": "GLOBAL"}
	s["pricingInfo"].([]any)[0].(map[string]any)["pricingExpression"] = map[string]any{"usageUnit": unit, "baseUnit": base, "baseUnitConversionFactor": factor, "tieredRates": []any{map[string]any{"startUsageAmount": 0, "unitPrice": map[string]any{"currencyCode": "USD", "units": "0"}}, map[string]any{"startUsageAmount": 50, "unitPrice": map[string]any{"currencyCode": "USD", "units": "1"}}}}
	return s
}
func protectionCatalog(t *testing.T, p ProtectionServiceProduct, skus ...map[string]any) Catalog {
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
func TestProtectionServiceRatesAndQuantities(t *testing.T) {
	u := ProtectionServiceUsage{Seconds: 2592000, LogIngestedBytes: 1 << 30, LogAdditionalRetentionBytes: 1 << 30, ActiveVersionReplicas: 1, SecretAccessOperations: 1, SecretRotationNotifications: 1}
	for _, p := range []ProtectionServiceProduct{LoggingIngestion, LoggingRetention, SecretVersionReplicas, SecretAccessOperations, SecretRotationNotifications} {
		c := protectionCatalog(t, p, protectionSKU(t, p))
		q, err := c.SelectProtectionService(p, "asia-south1", catalogNow)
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
		if _, err := c.SelectProtectionService(p, "asia-south1", catalogNow.Add(observation.MaxPricingEvidenceLifetime)); err == nil {
			t.Fatal("stale rate")
		}
	}
	u.Seconds = math.MaxInt64
	u.ActiveVersionReplicas = math.MaxInt64
	if n, unit, err := u.BaseQuantity(SecretVersionReplicas); err != nil || unit != "s" || n.String() != "85070591730234615847396907784232501249" {
		t.Fatal("overflow in replica seconds", n, unit, err)
	}
	for _, u := range []ProtectionServiceUsage{{}, {Seconds: 1, LogIngestedBytes: -1}, {Seconds: 1, LogAdditionalRetentionBytes: -1}, {Seconds: 1, ActiveVersionReplicas: -1}, {Seconds: 1, SecretAccessOperations: -1}, {Seconds: 1, SecretRotationNotifications: -1}} {
		if _, _, err := u.BaseQuantity(LoggingIngestion); err == nil {
			t.Fatal("invalid usage")
		}
	}
	if _, _, err := (ProtectionServiceUsage{Seconds: 1}).BaseQuantity("unknown"); err == nil {
		t.Fatal("unknown usage")
	}
}
func TestProtectionServiceSelectionRejectsWrongRateAndAmbiguity(t *testing.T) {
	for _, p := range []ProtectionServiceProduct{LoggingIngestion, LoggingRetention, SecretVersionReplicas, SecretAccessOperations, SecretRotationNotifications} {
		for _, fault := range []string{"description", "publisher", "category", "unit", "base", "region", "regional home"} {
			t.Run(string(p)+"/"+fault, func(t *testing.T) {
				s := protectionSKU(t, p)
				e := s["pricingInfo"].([]any)[0].(map[string]any)["pricingExpression"].(map[string]any)
				switch fault {
				case "description":
					s["description"] = "Vended Logs Storage"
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
				if _, err := protectionCatalog(t, p, s).SelectProtectionService(p, "us-central1", catalogNow); err == nil {
					t.Fatal("wrong rate admitted")
				}
			})
		}
		a, b := protectionSKU(t, p), protectionSKU(t, p)
		b["skuId"] = "DDDD-EEEE-FFFF"
		b["name"] = p.Service() + "/skus/DDDD-EEEE-FFFF"
		if _, err := protectionCatalog(t, p, a, b).SelectProtectionService(p, "us-central1", catalogNow); err == nil {
			t.Fatal("ambiguous rate")
		}
	}
	if _, err := (Catalog{}).SelectProtectionService("unknown", "us-central1", catalogNow); err == nil {
		t.Fatal("unknown product")
	}
}
func TestProtectionServiceCountConversionCannotScaleOperations(t *testing.T) {
	s := protectionSKU(t, SecretAccessOperations)
	e := s["pricingInfo"].([]any)[0].(map[string]any)["pricingExpression"].(map[string]any)
	e["baseUnitConversionFactor"] = 10000
	if _, err := protectionCatalog(t, SecretAccessOperations, s).SelectProtectionService(SecretAccessOperations, "us-central1", catalogNow); err == nil {
		t.Fatal("display batch size substituted for count conversion")
	}
}
