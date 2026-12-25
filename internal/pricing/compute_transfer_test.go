// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package pricing

import (
	"github.com/thelostorbital/ctrldb/internal/observation"
	"testing"
)

func computeTransferSKUs(t *testing.T) []map[string]any {
	t.Helper()
	out := internetSKUs(t)[:3]
	for i, s := range out {
		category := s["category"].(CatalogCategory)
		switch i {
		case 0:
			category.ResourceGroup = "InterregionEgress"
			s["description"] = "Network Inter Region Data Transfer Out from Fictional Source to Fictional Destination"
			s["geoTaxonomy"] = map[string]any{"type": "REGIONAL", "regions": []string{"us-central1"}}
		case 1:
			category.ResourceGroup = "InterregionIngress"
			s["description"] = "Network Inter Region Data Transfer In from Fictional Source to Fictional Destination"
			s["geoTaxonomy"] = map[string]any{"type": "REGIONAL", "regions": []string{"us-east1"}}
		case 2:
			category.ResourceGroup = "InterzoneEgress"
			s["description"] = "Network Inter Zone Data Transfer Out"
			s["geoTaxonomy"] = map[string]any{"type": "GLOBAL"}
		}
		s["category"] = category
		s["serviceRegions"] = []string{"us-central1", "us-east1"}
	}
	return out
}
func TestComputeTransferBindsDirectionalGeographyAndBothQuotes(t *testing.T) {
	c := internetCatalog(t, computeTransferSKUs(t))
	q, err := c.SelectRegionalComputeTransfer("us-central1", "us-east1", catalogNow)
	if err != nil || q.Outbound.SKUName() == "" || q.Inbound.SKUName() == "" || q.Outbound.SKUName() == q.Inbound.SKUName() {
		t.Fatal("missing endpoint pair", err)
	}
	if q.Outbound.SKUName() != ComputeCatalogService+"/skus/AAAA-BBBB-0000" || q.Inbound.SKUName() != ComputeCatalogService+"/skus/AAAA-BBBB-0001" {
		t.Fatal("endpoint quote roles swapped")
	}
	for _, pair := range [][2]string{{"us-east1", "us-central1"}, {"us-central1", "us-central1"}, {"us-central1", "us-west1"}, {"global", "us-east1"}, {"us-central1", ""}} {
		if _, err := c.SelectRegionalComputeTransfer(pair[0], pair[1], catalogNow); err == nil {
			t.Fatal("foreign or same-region route accepted", pair)
		}
	}
	if _, err := c.SelectRegionalComputeTransfer("us-central1", "us-east1", catalogNow.Add(observation.MaxPricingEvidenceLifetime)); err == nil {
		t.Fatal("expired route accepted")
	}
	if _, err := c.SelectComputeInterzone("us-central1", catalogNow); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SelectComputeInterzone("us-west1", catalogNow); err == nil {
		t.Fatal("unlisted interzone source accepted")
	}
}
func TestComputeTransferRefusesMissingAmbiguousOrMismatchedEndpoints(t *testing.T) {
	for name, change := range map[string]func([]map[string]any) []map[string]any{
		"missing ingress": func(s []map[string]any) []map[string]any { return s[:1] },
		"other inbound route": func(s []map[string]any) []map[string]any {
			s[1]["description"] = "Network Inter Region Data Transfer In from Other Source to Fictional Destination"
			return s
		},
		"wrong inbound geography": func(s []map[string]any) []map[string]any {
			s[1]["geoTaxonomy"] = map[string]any{"type": "REGIONAL", "regions": []string{"us-central1"}}
			return s
		},
		"global outbound": func(s []map[string]any) []map[string]any {
			s[0]["geoTaxonomy"] = map[string]any{"type": "GLOBAL"}
			return s
		},
		"unpriced ingress": func(s []map[string]any) []map[string]any {
			delete(s[1]["pricingInfo"].([]any)[0].(map[string]any)["pricingExpression"].(map[string]any), "tieredRates")
			return s
		},
		"wrong byte factor": func(s []map[string]any) []map[string]any {
			s[0]["pricingInfo"].([]any)[0].(map[string]any)["pricingExpression"].(map[string]any)["baseUnitConversionFactor"] = 1
			return s
		},
		"vpn": func(s []map[string]any) []map[string]any {
			c := s[0]["category"].(CatalogCategory)
			c.ResourceGroup = "VPNInterregionEgress"
			s[0]["category"] = c
			return s
		},
		"ambiguous ingress": func(s []map[string]any) []map[string]any {
			b := computeTransferSKUs(t)[1]
			b["skuId"] = "DDDD-EEEE-FFFF"
			b["name"] = ComputeCatalogService + "/skus/DDDD-EEEE-FFFF"
			return append(s, b)
		},
		"ambiguous egress": func(s []map[string]any) []map[string]any {
			b := computeTransferSKUs(t)[0]
			b["skuId"] = "DDDD-EEEE-FFFF"
			b["name"] = ComputeCatalogService + "/skus/DDDD-EEEE-FFFF"
			return append(s, b)
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := internetCatalog(t, change(computeTransferSKUs(t))).SelectRegionalComputeTransfer("us-central1", "us-east1", catalogNow); err == nil {
				t.Fatal("invalid route admitted")
			}
		})
	}
}

func TestComputeInterzoneRejectsIngressAndWrongDimensions(t *testing.T) {
	for _, fault := range []string{"ingress", "decimal bytes", "time"} {
		skus := computeTransferSKUs(t)
		expression := skus[2]["pricingInfo"].([]any)[0].(map[string]any)["pricingExpression"].(map[string]any)
		switch fault {
		case "ingress":
			skus[2]["description"] = "Network Inter Zone Data Transfer In"
		case "decimal bytes":
			expression["baseUnitConversionFactor"] = 1000000000
		case "time":
			expression["baseUnit"] = "s"
		}
		if _, err := internetCatalog(t, skus).SelectComputeInterzone("us-central1", catalogNow); err == nil {
			t.Fatal("incorrect interzone tariff", fault)
		}
	}
}
