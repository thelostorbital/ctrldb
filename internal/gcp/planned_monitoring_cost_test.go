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

func monitoringCostFixture(t *testing.T) (provision.Plan, PricingCatalog, time.Time) {
	t.Helper()
	plan, catalogs, at := protectionCostFixture(t)
	c := catalogs[pricing.SecretManagerCatalogService]
	q, err := c.catalog.SelectProtectionService(pricing.SecretAccessOperations, "us-central1", at)
	if err != nil {
		t.Fatal(err)
	}
	var skus []map[string]any
	for i, description := range []string{"Metric Volume", "Time series billed count"} {
		var s map[string]any
		if json.Unmarshal(q.JSON(), &s) != nil {
			t.Fatal("fixture")
		}
		id := []string{"AAAA-AAAA-AAAA", "BBBB-BBBB-BBBB"}[i]
		s["skuId"], s["name"], s["description"] = id, pricing.MonitoringCatalogService+"/skus/"+id, description
		s["category"] = pricing.CatalogCategory{ServiceDisplayName: "Cloud Monitoring", ResourceFamily: "ApplicationServices", ResourceGroup: "Monitoring", UsageType: "OnDemand"}
		if i == 0 {
			e := s["pricingInfo"].([]any)[0].(map[string]any)["pricingExpression"].(map[string]any)
			e["usageUnit"], e["baseUnit"], e["baseUnitConversionFactor"] = "MiBy", "By", 1048576
		}
		skus = append(skus, s)
	}
	raw, err := json.Marshal(map[string]any{"skus": skus})
	if err != nil {
		t.Fatal(err)
	}
	c.catalog, err = pricing.ParseCatalog(pricing.MonitoringCatalogService, []pricing.CatalogPage{{ObservedAt: at, Response: raw}})
	if err != nil {
		t.Fatal(err)
	}
	c.request.Service = pricing.MonitoringCatalogService
	return plan, c, at
}
func TestPlannedMonitoringBindsUsageScopeAndDeadline(t *testing.T) {
	plan, c, at := monitoringCostFixture(t)
	u := pricing.MonitoringUsage{Seconds: 3600, MetricBytes: 1048576, QueryUnits: 3}
	got, err := pricePlannedMonitoring(plan, u, c, at)
	if err != nil {
		t.Fatal(err)
	}
	if amount, err := got.Micros(plan, u, at); err != nil || amount != 4000000 {
		t.Fatal(amount, err)
	}
	var w struct {
		Complete   bool `json:"completeDeploymentEstimate"`
		Usage      pricing.MonitoringUsage
		Components []json.RawMessage
	}
	if json.Unmarshal(got.JSON(), &w) != nil || w.Complete || w.Usage != u || len(w.Components) != 2 {
		t.Fatal("scope lost")
	}
	raw := got.JSON()
	raw[0] = 0
	if !json.Valid(got.JSON()) {
		t.Fatal("alias")
	}
	changed := u
	changed.QueryUnits++
	if got.FreshFor(plan, changed, at) || got.FreshFor(provision.Plan{}, u, at) || got.FreshFor(plan, u, at.Add(time.Minute)) || got.FreshFor(plan, u, at.Add(-time.Second)) {
		t.Fatal("unbound receipt")
	}
	if _, err := (PlannedMonitoringCost{}).Micros(plan, u, at); err == nil {
		t.Fatal("zero evidence")
	}
}
func TestPlannedMonitoringRejectsForeignStaleAndOverflow(t *testing.T) {
	plan, c, at := monitoringCostFixture(t)
	for _, fault := range []string{"project", "account", "region", "service", "stale"} {
		bad := c
		switch fault {
		case "project":
			bad.request.Project = "other-project"
		case "account":
			bad.request.Account = "other@example.invalid"
		case "region":
			bad.request.Region = "us-east1"
		case "service":
			bad.request.Service = pricing.StorageCatalogService
		case "stale":
			bad.validUntil = at
		}
		if got, err := pricePlannedMonitoring(plan, pricing.MonitoringUsage{Seconds: 1}, bad, at); err == nil || got.JSON() != nil {
			t.Fatal(fault)
		}
	}
	for _, u := range []pricing.MonitoringUsage{{}, {Seconds: 1, QueryUnits: -1}, {Seconds: 1, QueryUnits: math.MaxInt64}} {
		if got, err := pricePlannedMonitoring(plan, u, c, at); err == nil || got.JSON() != nil {
			t.Fatal("invalid/overflow")
		}
	}
}

func TestObserveMonitoringRequiresCompleteCatalog(t *testing.T) {
	plan, catalog, at := monitoringCostFixture(t)
	for _, fault := range []string{"success", "catalog failed", "warning", "canceled", "rollback"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, _, _ := publicBootSourceClient(t)
			c.evidenceTTL = time.Minute
			script := "#!/bin/sh\ncase \"$6\" in\n"
			for _, service := range []string{pricing.MonitoringCatalogService} {
				var skus []json.RawMessage
				for _, product := range []pricing.MonitoringProduct{pricing.MonitoringMetricVolume, pricing.MonitoringQueryUnits} {
					q, err := catalog.catalog.SelectMonitoring(product, "us-central1", at)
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
			usage := pricing.MonitoringUsage{Seconds: 3600, MetricBytes: 800, QueryUnits: 10}
			got, err := c.ObservePlannedMonitoringCost(ctx, plan, usage)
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
