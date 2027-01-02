// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/pricing"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func networkLogCostFixture(t *testing.T) (provision.Plan, map[string]PricingCatalog, time.Time) {
	t.Helper()
	plan, _, base := plannedCostFixture(t)
	at := fixedClock()
	source, old := natCostCatalog(t, nil)
	q, err := source.SelectPublicNAT(pricing.PublicNATGateway, old)
	if err != nil {
		t.Fatal(err)
	}
	result := map[string]PricingCatalog{}
	for _, service := range []string{pricing.NetworkingCatalogService, pricing.LoggingCatalogService} {
		type shape struct {
			description, unit, base string
			factor                  int64
		}
		shapes := []shape{{"Vended Logs Storage", "GiBy", "By", 1073741824}, {"Log Retention cost", "GiBy.mo", "By.s", 2783138807808000}}
		category := pricing.CatalogCategory{ServiceDisplayName: "Cloud Logging", ResourceFamily: "ApplicationServices", ResourceGroup: "Logs", UsageType: "OnDemand"}
		if service == pricing.NetworkingCatalogService {
			shapes = []shape{{"Networking Telemetry", "GiBy", "By", 1 << 30}}
			category = pricing.CatalogCategory{ServiceDisplayName: "Networking", ResourceFamily: "Network", ResourceGroup: "VPCFlowLogsGeneration", UsageType: "OnDemand"}
		}
		var skus []map[string]any
		for i, p := range shapes {
			var s map[string]any
			if json.Unmarshal(q.quote.JSON(), &s) != nil {
				t.Fatal("fixture")
			}
			id := []string{"AAAA-AAAA-AAAA", "BBBB-BBBB-BBBB", "CCCC-CCCC-CCCC"}[i]
			s["skuId"] = id
			s["name"] = service + "/skus/" + id
			s["description"] = p.description
			s["category"] = category
			s["serviceRegions"] = []string{"global"}
			s["geoTaxonomy"] = map[string]any{"type": "GLOBAL"}
			e := s["pricingInfo"].([]any)[0].(map[string]any)["pricingExpression"].(map[string]any)
			e["usageUnit"] = p.unit
			e["baseUnit"] = p.base
			e["baseUnitConversionFactor"] = p.factor
			skus = append(skus, s)
		}
		raw, err := json.Marshal(map[string]any{"skus": skus})
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := pricing.ParseCatalog(service, []pricing.CatalogPage{{ObservedAt: at, Response: raw}})
		if err != nil {
			t.Fatal(err)
		}
		c := base
		c.catalog = parsed
		c.request.Service = service
		c.observedAt = at
		c.validUntil = at.Add(time.Minute)
		result[service] = c
	}
	return plan, result, at
}
func TestPlannedNetworkLogsRetainScopeAndAssumptions(t *testing.T) {
	plan, catalogs, at := networkLogCostFixture(t)
	u := pricing.NetworkLogUsage{Seconds: 2592000, GeneratedBytes: 1 << 30, StoredBytes: 2 << 30, AdditionalRetentionBytes: 3 << 30}
	cost, err := pricePlannedNetworkLogs(plan, u, catalogs, at)
	if err != nil {
		t.Fatal(err)
	}
	if amount, err := cost.Micros(plan, u, at); err != nil || amount != 6000000 {
		t.Fatal(amount, err)
	}
	var w struct {
		Complete   bool `json:"completeDeploymentEstimate"`
		Usage      pricing.NetworkLogUsage
		Components []json.RawMessage
	}
	if json.Unmarshal(cost.JSON(), &w) != nil || w.Complete || w.Usage != u || len(w.Components) != 3 {
		t.Fatal("lost scope")
	}
	b := cost.JSON()
	b[0] = 0
	if !json.Valid(cost.JSON()) {
		t.Fatal("aliased evidence")
	}
	changed := u
	changed.GeneratedBytes++
	if cost.FreshFor(plan, changed, at) || cost.FreshFor(provision.Plan{}, u, at) || cost.FreshFor(plan, u, at.Add(time.Minute)) || cost.FreshFor(plan, u, at.Add(-time.Second)) {
		t.Fatal("unbound receipt")
	}
	if _, err := (PlannedNetworkLogCost{}).Micros(plan, u, at); err == nil {
		t.Fatal("zero evidence")
	}
}
func TestPlannedNetworkLogsRefuseMissingForeignStaleAndOverflow(t *testing.T) {
	plan, catalogs, at := networkLogCostFixture(t)
	for _, fault := range []string{"missing", "project", "number", "account", "region", "service", "stale"} {
		changed := map[string]PricingCatalog{}
		for k, v := range catalogs {
			changed[k] = v
		}
		c := changed[pricing.LoggingCatalogService]
		switch fault {
		case "missing":
			delete(changed, pricing.LoggingCatalogService)
		case "project":
			c.request.Project = "other-project"
		case "number":
			c.projectNumber = "987654321"
		case "account":
			c.request.Account = "other@example.invalid"
		case "region":
			c.request.Region = "us-east1"
		case "service":
			c.request.Service = pricing.StorageCatalogService
		case "stale":
			c.validUntil = at
		}
		if fault != "missing" {
			changed[pricing.LoggingCatalogService] = c
		}
		if v, err := pricePlannedNetworkLogs(plan, pricing.NetworkLogUsage{Seconds: 1}, changed, at); err == nil || v.JSON() != nil {
			t.Fatal("partial/foreign receipt", fault)
		}
	}
	for _, u := range []pricing.NetworkLogUsage{{}, {Seconds: 1, GeneratedBytes: -1}, {Seconds: math.MaxInt64, AdditionalRetentionBytes: math.MaxInt64}} {
		if v, err := pricePlannedNetworkLogs(plan, u, catalogs, at); err == nil || v.JSON() != nil {
			t.Fatal("invalid or overflow receipt")
		}
	}
}

func TestObserveNetworkLogsRequiresBothCompleteCatalogs(t *testing.T) {
	plan, catalogs, at := networkLogCostFixture(t)
	for _, fault := range []string{"success", "second catalog failed", "warning", "canceled", "rollback"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, _, _ := publicBootSourceClient(t)
			c.evidenceTTL = time.Minute
			script := "#!/bin/sh\ncase \"$6\" in\n"
			for _, service := range []string{pricing.NetworkingCatalogService, pricing.LoggingCatalogService} {
				var skus []json.RawMessage
				for _, product := range []pricing.NetworkLogProduct{pricing.NetworkLogGeneration, pricing.NetworkLogStorage, pricing.NetworkLogRetention} {
					if product.Service() != service {
						continue
					}
					q, err := catalogs[service].catalog.SelectNetworkLog(product, "us-central1", at)
					if err != nil {
						t.Fatal(err)
					}
					skus = append(skus, q.JSON())
				}
				raw, err := json.Marshal(map[string]any{"skus": skus})
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(raw), "'") {
					t.Fatal("fixture shell quote")
				}
				script += "*" + service + "*) "
				if service == pricing.LoggingCatalogService && fault == "second catalog failed" {
					script += "exit 1;;\n"
					continue
				}
				if service == pricing.LoggingCatalogService && fault == "warning" {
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
			usage := pricing.NetworkLogUsage{Seconds: 3600, GeneratedBytes: 1024, StoredBytes: 2048}
			got, err := c.ObservePlannedNetworkLogCost(ctx, plan, usage)
			if fault == "success" {
				if err != nil || !got.FreshFor(plan, usage, at) {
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
