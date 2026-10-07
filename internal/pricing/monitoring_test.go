// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package pricing

import (
	"github.com/thelostorbital/ctrldb/internal/observation"
	"testing"
)

func monitoringSKU(t *testing.T, p MonitoringProduct) map[string]any {
	s := protectionSKU(t, SecretAccessOperations)
	s["name"] = MonitoringCatalogService + "/skus/AAAA-BBBB-CCCC"
	s["category"] = CatalogCategory{"Cloud Monitoring", "ApplicationServices", "Monitoring", "OnDemand"}
	s["description"] = "Time series billed count"
	if p == MonitoringMetricVolume {
		s["description"] = "Metric Volume"
		e := s["pricingInfo"].([]any)[0].(map[string]any)["pricingExpression"].(map[string]any)
		e["usageUnit"], e["baseUnit"], e["baseUnitConversionFactor"] = "MiBy", "By", 1048576
	}
	return s
}
func monitoringCatalog(t *testing.T, skus ...map[string]any) Catalog {
	t.Helper()
	values := make([]any, len(skus))
	for i, s := range skus {
		values[i] = s
	}
	c, err := ParseCatalog(MonitoringCatalogService, []CatalogPage{fictionalPage(t, "", "", values...)})
	if err != nil {
		t.Fatal(err)
	}
	return c
}
func TestMonitoringRatesUseBillableTotalsWithoutFreeAllowance(t *testing.T) {
	u := MonitoringUsage{Seconds: 3600, MetricBytes: 1048576, QueryUnits: 3}
	for _, p := range []MonitoringProduct{MonitoringMetricVolume, MonitoringQueryUnits} {
		q, err := monitoringCatalog(t, monitoringSKU(t, p)).SelectMonitoring(p, "asia-south1", catalogNow)
		if err != nil {
			t.Fatal(err)
		}
		n, unit, err := u.BaseQuantity(p)
		if err != nil {
			t.Fatal(err)
		}
		want := int64(1000000)
		if p == MonitoringQueryUnits {
			want = 3000000
		}
		got, err := q.ConservativeMicros(n, unit)
		if err != nil || got != want {
			t.Fatal(got, err)
		}
		if _, err := monitoringCatalog(t, monitoringSKU(t, p)).SelectMonitoring(p, "asia-south1", catalogNow.Add(observation.MaxPricingEvidenceLifetime)); err == nil {
			t.Fatal("stale")
		}
	}
	for _, u := range []MonitoringUsage{{}, {Seconds: 1, MetricBytes: -1}, {Seconds: 1, QueryUnits: -1}} {
		if _, _, err := u.BaseQuantity(MonitoringMetricVolume); err == nil {
			t.Fatal("invalid usage")
		}
	}
	if _, _, err := u.BaseQuantity("unknown"); err == nil {
		t.Fatal("unknown product")
	}
}
func TestMonitoringRejectsObsoleteMissingAmbiguousAndWrongRates(t *testing.T) {
	for _, fault := range []string{"obsolete", "no rate", "category", "unit", "conversion", "region", "ambiguous"} {
		t.Run(fault, func(t *testing.T) {
			s := monitoringSKU(t, MonitoringQueryUnits)
			e := s["pricingInfo"].([]any)[0].(map[string]any)["pricingExpression"].(map[string]any)
			switch fault {
			case "obsolete":
				s["description"] = "Monitoring API Requests"
			case "no rate":
				delete(e, "tieredRates")
			case "category":
				s["category"] = CatalogCategory{"Cloud Monitoring", "ApplicationServices", "Ops", "OnDemand"}
			case "unit":
				e["baseUnit"] = "requests"
			case "conversion":
				e["baseUnitConversionFactor"] = 1000000
			case "region":
				s["geoTaxonomy"] = map[string]any{"type": "REGIONAL", "regions": []string{"us-central1"}}
				s["serviceRegions"] = []string{"us-central1"}
			}
			skus := []map[string]any{s}
			if fault == "ambiguous" {
				other := monitoringSKU(t, MonitoringQueryUnits)
				other["skuId"] = "DDDD-EEEE-FFFF"
				other["name"] = MonitoringCatalogService + "/skus/DDDD-EEEE-FFFF"
				skus = append(skus, other)
			}
			if _, err := monitoringCatalog(t, skus...).SelectMonitoring(MonitoringQueryUnits, "us-central1", catalogNow); err == nil {
				t.Fatal("wrong rate admitted")
			}
		})
	}
}
