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

func archiveCostFixture(t *testing.T) (provision.Plan, PricingCatalog, time.Time) {
	t.Helper()
	plan, catalogs, at := protectionCostFixture(t)
	c := catalogs[pricing.SecretManagerCatalogService]
	q, err := c.catalog.SelectProtectionService(pricing.SecretAccessOperations, "us-central1", at)
	if err != nil {
		t.Fatal(err)
	}
	var skus []map[string]any
	for i, description := range []string{"Archive Storage Fictional", "Archive Storage Fictional (Early Delete)", "Regional Archive Class A Operations", "Regional Archive Class B Operations", "Archive Data Retrieval"} {
		var s map[string]any
		if json.Unmarshal(q.JSON(), &s) != nil {
			t.Fatal("fixture")
		}
		id := []string{"AAAA-AAAA-AAAA", "BBBB-BBBB-BBBB", "CCCC-CCCC-CCCC", "DDDD-DDDD-DDDD", "EEEE-EEEE-EEEE"}[i]
		s["skuId"], s["name"], s["description"] = id, pricing.StorageCatalogService+"/skus/"+id, description
		category := pricing.CatalogCategory{ServiceDisplayName: "Cloud Storage", ResourceFamily: "Storage", ResourceGroup: "ArchiveOps", UsageType: "OnDemand"}
		e := s["pricingInfo"].([]any)[0].(map[string]any)["pricingExpression"].(map[string]any)
		if i < 2 {
			category.ResourceGroup = "ArchiveStorage"
			s["serviceRegions"] = []string{"us-central1"}
			s["geoTaxonomy"] = map[string]any{"type": "REGIONAL", "regions": []string{"us-central1"}}
			e["usageUnit"], e["baseUnit"], e["baseUnitConversionFactor"] = "GiBy.mo", "By.s", int64(2783138807808000)
			if i == 1 {
				e["usageUnit"], e["baseUnitConversionFactor"] = "GiBy.d", int64(92771293593600)
			}
		} else if i == 4 {
			e["usageUnit"], e["baseUnit"], e["baseUnitConversionFactor"] = "GiBy", "By", int64(1073741824)
		}
		s["category"] = category
		skus = append(skus, s)
	}
	raw, err := json.Marshal(map[string]any{"skus": skus})
	if err != nil {
		t.Fatal(err)
	}
	c.catalog, err = pricing.ParseCatalog(pricing.StorageCatalogService, []pricing.CatalogPage{{ObservedAt: at, Response: raw}})
	if err != nil {
		t.Fatal(err)
	}
	c.request.Service = pricing.StorageCatalogService
	return plan, c, at
}
func TestPlannedAuditArchiveBindsUsageScopeAndDeadline(t *testing.T) {
	plan, c, at := archiveCostFixture(t)
	u := pricing.RegionalArchiveUsage{Seconds: 2592000, LiveBytes: 1 << 30, ClassAOperations: 3, ClassBOperations: 4, RetrievalBytes: 2 << 30, EarlyDeletedBytes: 1 << 30, EarlyDeleteRemainingSeconds: 86400}
	got, err := pricePlannedAuditArchive(plan, u, c, at)
	if err != nil {
		t.Fatal(err)
	}
	if amount, err := got.Micros(plan, u, at); err != nil || amount != 11000000 {
		t.Fatal(amount, err)
	}
	var w struct {
		Complete   bool `json:"completeDeploymentEstimate"`
		Usage      pricing.RegionalArchiveUsage
		Components []json.RawMessage
	}
	if json.Unmarshal(got.JSON(), &w) != nil || w.Complete || w.Usage != u || len(w.Components) != 5 {
		t.Fatal("scope lost")
	}
	raw := got.JSON()
	raw[0] = 0
	if !json.Valid(got.JSON()) {
		t.Fatal("alias")
	}
	changed := u
	changed.RetrievalBytes++
	if got.FreshFor(plan, changed, at) || got.FreshFor(provision.Plan{}, u, at) || got.FreshFor(plan, u, at.Add(time.Minute)) || got.FreshFor(plan, u, at.Add(-time.Second)) {
		t.Fatal("unbound receipt")
	}
	if _, err := (PlannedAuditArchiveCost{}).Micros(plan, u, at); err == nil {
		t.Fatal("zero evidence")
	}
}
func TestPlannedAuditArchiveRejectsForeignStaleAndOverflow(t *testing.T) {
	plan, c, at := archiveCostFixture(t)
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
			bad.request.Service = pricing.MonitoringCatalogService
		case "stale":
			bad.validUntil = at
		}
		if got, err := pricePlannedAuditArchive(plan, pricing.RegionalArchiveUsage{Seconds: 1}, bad, at); err == nil || got.JSON() != nil {
			t.Fatal(fault)
		}
	}
	for _, u := range []pricing.RegionalArchiveUsage{{}, {Seconds: 1, RetrievalBytes: -1}, {Seconds: 1, ClassAOperations: math.MaxInt64}} {
		if got, err := pricePlannedAuditArchive(plan, u, c, at); err == nil || got.JSON() != nil {
			t.Fatal("invalid/overflow")
		}
	}
}

func TestObserveAuditArchiveRequiresCompleteCatalog(t *testing.T) {
	plan, catalog, at := archiveCostFixture(t)
	for _, fault := range []string{"success", "catalog failed", "warning", "canceled", "rollback"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, _, _ := publicBootSourceClient(t)
			c.evidenceTTL = time.Minute
			script := "#!/bin/sh\ncase \"$6\" in\n"
			for _, service := range []string{pricing.StorageCatalogService} {
				var skus []json.RawMessage
				for _, product := range []pricing.RegionalArchiveProduct{pricing.RegionalArchiveCapacity, pricing.RegionalArchiveClassA, pricing.RegionalArchiveClassB, pricing.RegionalArchiveRetrieval, pricing.RegionalArchiveEarlyDelete} {
					q, err := catalog.catalog.SelectRegionalArchiveStorage(product, "us-central1", at)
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
			usage := pricing.RegionalArchiveUsage{Seconds: 3600, LiveBytes: 800, ClassAOperations: 10}
			got, err := c.ObservePlannedAuditArchiveCost(ctx, plan, usage)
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
