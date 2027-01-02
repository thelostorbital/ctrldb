// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func computeTransferCostFixture(t *testing.T) (provision.Plan, PricingCatalog, provision.ComputeTransferForecast, []json.RawMessage) {
	t.Helper()
	p, _, c := plannedCostFixture(t)
	q, err := c.catalog.SelectInfrastructure(pricing.E2Core, "us-central1", fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	var skus []json.RawMessage
	for i, shape := range []struct{ group, description, region string }{
		{"InterzoneEgress", "Network Inter Zone Data Transfer Out", "global"},
		{"InterregionEgress", "Network Inter Region Data Transfer Out from Fictional Home to Fictional Peer", "us-central1"},
		{"InterregionIngress", "Network Inter Region Data Transfer In from Fictional Home to Fictional Peer", "us-east1"},
		{"InterregionEgress", "Network Inter Region Data Transfer Out from Fictional Peer to Fictional Home", "us-east1"},
		{"InterregionIngress", "Network Inter Region Data Transfer In from Fictional Peer to Fictional Home", "us-central1"},
	} {
		var s map[string]any
		if json.Unmarshal(q.JSON(), &s) != nil {
			t.Fatal("fixture")
		}
		id := fmt.Sprintf("AAAA-BBBB-%04d", i)
		s["name"] = pricing.ComputeCatalogService + "/skus/" + id
		s["skuId"] = id
		s["description"] = shape.description
		s["category"] = pricing.CatalogCategory{ServiceDisplayName: "Compute Engine", ResourceFamily: "Network", ResourceGroup: shape.group, UsageType: "OnDemand"}
		s["serviceRegions"] = []string{"us-central1", "us-east1"}
		s["geoTaxonomy"] = map[string]any{"type": "REGIONAL", "regions": []string{shape.region}}
		if i == 0 {
			s["geoTaxonomy"] = map[string]any{"type": "GLOBAL"}
		}
		s["pricingInfo"].([]any)[0].(map[string]any)["pricingExpression"] = map[string]any{"usageUnit": "GiBy", "baseUnit": "By", "baseUnitConversionFactor": 1 << 30, "tieredRates": []any{map[string]any{"unitPrice": map[string]any{"currencyCode": "USD", "units": "0", "nanos": (i + 1) * 100000000}}}}
		b, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		skus = append(skus, b)
	}
	raw, _ := json.Marshal(map[string]any{"skus": skus})
	c.catalog, err = pricing.ParseCatalog(pricing.ComputeCatalogService, []pricing.CatalogPage{{ObservedAt: fixedClock(), Response: raw}})
	if err != nil {
		t.Fatal(err)
	}
	return p, c, computeTransferForecastForTest(t, p, 3600), skus
}
func computeTransferForecastForTest(t *testing.T, p provision.Plan, seconds int64) provision.ComputeTransferForecast {
	t.Helper()
	r, err := p.Review(fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(map[string]any{"schema": "ComputeTransferForecastV1", "planSha256": r.DocumentSHA256, "seconds": seconds, "interzoneBytes": 1 << 30, "routes": []provision.ComputeTransferRoute{{Source: "us-central1", Destination: "us-east1", Bytes: 2 << 30}, {Source: "us-east1", Destination: "us-central1", Bytes: 3 << 30}}})
	if err != nil {
		t.Fatal(err)
	}
	f, err := provision.ParseComputeTransferForecast(b, p, fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	return f
}
func TestPlannedComputeTransferChargesBothEndpointsAndDirections(t *testing.T) {
	p, c, f, _ := computeTransferCostFixture(t)
	at := fixedClock()
	v, err := c.PricePlannedComputeTransfer(p, f, 3600, at)
	if err != nil {
		t.Fatal(err)
	}
	// 0.1 interzone + 2*(0.2+0.3) outgoing + 3*(0.4+0.5) incoming.
	n, err := v.Micros(p, f, 3600, at)
	if err != nil || n != 3800000 || len(v.quotes) != 5 {
		t.Fatal(n, err)
	}
	for _, seconds := range []int64{60, 86400} {
		got, err := c.PricePlannedComputeTransfer(p, computeTransferForecastForTest(t, p, seconds), seconds, at)
		if err != nil || got.micros != 3800000 {
			t.Fatal("total bytes multiplied by duration", err)
		}
	}
	if v.FreshFor(p, f, 3601, at) || v.FreshFor(p, f, 3600, at.Add(-time.Second)) || v.FreshFor(p, f, 3600, c.validUntil) || v.FreshFor(provision.Plan{}, f, 3600, at) || v.FreshFor(p, provision.ComputeTransferForecast{}, 3600, at) {
		t.Fatal("unbound receipt")
	}
	b := v.JSON()
	b[0] = 0
	if !json.Valid(v.JSON()) {
		t.Fatal("aliased receipt")
	}
	var receipt struct {
		Complete   bool `json:"completeDeploymentEstimate"`
		Components []struct {
			Charge string
			Bytes  int64
		}
	}
	if json.Unmarshal(v.JSON(), &receipt) != nil || receipt.Complete || len(receipt.Components) != 5 || receipt.Components[2].Charge != "regional-inbound" || receipt.Components[2].Bytes != 2<<30 {
		t.Fatal("lost assumptions")
	}
	changed := strings.Replace(string(f.JSON()), `"interzoneBytes":1073741824`, `"interzoneBytes":0`, 1)
	other, err := provision.ParseComputeTransferForecast([]byte(changed), p, at)
	if err != nil || v.FreshFor(p, other, 3600, at) {
		t.Fatal("unbound usage", err)
	}
}
func TestPlannedComputeTransferRejectsForeignStaleAndMissingRates(t *testing.T) {
	p, c, f, skus := computeTransferCostFixture(t)
	at := fixedClock()
	for _, fault := range []string{"account", "project", "region", "service", "stale", "missing", "overflow", "sum overflow"} {
		changed := c
		switch fault {
		case "account":
			changed.request.Account = "other@example.invalid"
		case "project":
			changed.request.Project = "other-project"
		case "region":
			changed.request.Region = "us-east1"
		case "service":
			changed.request.Service = pricing.StorageCatalogService
		case "stale":
			changed.validUntil = at
		case "missing":
			raw, _ := json.Marshal(map[string]any{"skus": skus[:4]})
			var err error
			changed.catalog, err = pricing.ParseCatalog(pricing.ComputeCatalogService, []pricing.CatalogPage{{ObservedAt: at, Response: raw}})
			if err != nil {
				t.Fatal(err)
			}
		case "sum overflow":
			large := make([]json.RawMessage, len(skus))
			for i, raw := range skus {
				large[i] = json.RawMessage(strings.ReplaceAll(string(raw), `"units":"0"`, `"units":"1000000000000"`))
			}
			raw, _ := json.Marshal(map[string]any{"skus": large})
			var err error
			changed.catalog, err = pricing.ParseCatalog(pricing.ComputeCatalogService, []pricing.CatalogPage{{ObservedAt: at, Response: raw}})
			if err != nil {
				t.Fatal(err)
			}

		case "overflow":
			high := strings.ReplaceAll(string(skus[0]), `"units":"0"`, `"units":"9223372036854775807"`)
			raw, _ := json.Marshal(map[string]any{"skus": append([]json.RawMessage{json.RawMessage(high)}, skus[1:]...)})
			var err error
			changed.catalog, err = pricing.ParseCatalog(pricing.ComputeCatalogService, []pricing.CatalogPage{{ObservedAt: at, Response: raw}})
			if err != nil {
				t.Fatal(err)
			}
		}
		if got, err := changed.PricePlannedComputeTransfer(p, f, 3600, at); err == nil || got.JSON() != nil {
			t.Fatal("partial/foreign receipt", fault)
		}
	}
	// Even zero traffic requires all rates for explicitly listed routes.
	zero := strings.ReplaceAll(string(f.JSON()), "1073741824", "0")
	zero = strings.ReplaceAll(zero, "2147483648", "0")
	zero = strings.ReplaceAll(zero, "3221225472", "0")
	z, err := provision.ParseComputeTransferForecast([]byte(zero), p, at)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.PricePlannedComputeTransfer(p, z, 3600, at)
	if err != nil || got.micros != 0 || len(got.quotes) != 5 {
		t.Fatal("zero rates", err)
	}
	raw, _ := json.Marshal(map[string]any{"skus": skus[:4]})
	c.catalog, err = pricing.ParseCatalog(pricing.ComputeCatalogService, []pricing.CatalogPage{{ObservedAt: at, Response: raw}})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := c.PricePlannedComputeTransfer(p, z, 3600, at); err == nil || got.JSON() != nil {
		t.Fatal("missing zero rate accepted")
	}
}

func TestObserveComputeTransferRequiresCompleteCatalog(t *testing.T) {
	plan, _, forecast, fixtureSKUs := computeTransferCostFixture(t)
	at := fixedClock()
	for _, fault := range []string{"success", "catalog failed", "warning", "canceled", "rollback"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, _, _ := publicBootSourceClient(t)
			c.evidenceTTL = time.Minute
			script := "#!/bin/sh\ncase \"$6\" in\n"
			for _, service := range []string{pricing.ComputeCatalogService} {
				skus := fixtureSKUs
				raw, err := json.Marshal(map[string]any{"skus": skus})
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(raw), "'") {
					t.Fatal("fixture shell quote")
				}
				script += "*" + service + "*) "
				if fault == "catalog failed" {
					script += "exit 1;;\n"
					continue
				}
				if fault == "warning" {
					script += "printf 'SYNTHETIC_SECRET' >&2; "
				}
				script += "printf '%s' '" + string(raw) + "';;\n"
			}
			script += "*) exit 9;; esac\n"
			python := filepath.Join(t.TempDir(), "python")
			if err := os.WriteFile(python, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			info, _ := json.Marshal(map[string]any{"basic": map[string]string{"python_location": python, "python_version": "3.13.5 (main)", "version": "586.0.0"}, "installation": map[string]string{"sdk_root": filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable))}})
			scriptResponse(t, sdk, "info", string(info), 0)
			if fault == "rollback" {
				n := 0
				c.clock = func() time.Time {
					n++
					if n > 1 {
						return at.Add(-time.Second)
					}
					return at
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}

			got, err := c.ObservePlannedComputeTransferCost(ctx, plan, forecast, 3600)
			if fault == "success" {
				if err != nil || !got.FreshFor(plan, forecast, 3600, at) {
					t.Fatal("complete catalogs rejected", err)
				}
			} else if err == nil || got.JSON() != nil {
				t.Fatal("partial receipt")
			}
			if err != nil && strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("provider secret leaked")
			}
			if fault == "canceled" && len(commandLog(t, sdk)) != 0 {
				t.Fatal("cancellation reached provider")
			}
		})
	}
}
