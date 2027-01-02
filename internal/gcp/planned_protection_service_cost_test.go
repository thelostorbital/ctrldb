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

func protectionCostFixture(t *testing.T) (provision.Plan, map[string]PricingCatalog, time.Time) {
	t.Helper()
	plan, _, base := plannedCostFixture(t)
	at := fixedClock()
	source, old := natCostCatalog(t, nil)
	q, err := source.SelectPublicNAT(pricing.PublicNATGateway, old)
	if err != nil {
		t.Fatal(err)
	}
	result := map[string]PricingCatalog{}
	for _, service := range []string{pricing.LoggingCatalogService, pricing.SecretManagerCatalogService} {
		type shape struct {
			description, unit, base string
			factor                  int64
		}
		shapes := []shape{{"Log Storage cost", "GiBy", "By", 1073741824}, {"Log Retention cost", "GiBy.mo", "By.s", 2783138807808000}}
		category := pricing.CatalogCategory{ServiceDisplayName: "Cloud Logging", ResourceFamily: "ApplicationServices", ResourceGroup: "Logs", UsageType: "OnDemand"}
		if service == pricing.SecretManagerCatalogService {
			shapes = []shape{{"Secret version replica storage", "mo", "s", 2592000}, {"Secret access operations", "count", "count", 1}, {"Secret rotate operations", "count", "count", 1}}
			category.ServiceDisplayName = "Secret Manager"
			category.ResourceGroup = "SecretManager"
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
func TestPlannedProtectionServicesRetainScopeAndAssumptions(t *testing.T) {
	plan, catalogs, at := protectionCostFixture(t)
	u := pricing.ProtectionServiceUsage{Seconds: 2592000, LogIngestedBytes: 1 << 30, LogAdditionalRetentionBytes: 2 << 30, ActiveVersionReplicas: 3, SecretAccessOperations: 4, SecretRotationNotifications: 5}
	cost, err := pricePlannedProtectionServices(plan, u, catalogs, at)
	if err != nil {
		t.Fatal(err)
	}
	if amount, err := cost.Micros(plan, u, at); err != nil || amount != 15000000 {
		t.Fatal(amount, err)
	}
	var w struct {
		Complete   bool `json:"completeDeploymentEstimate"`
		Usage      pricing.ProtectionServiceUsage
		Components []json.RawMessage
	}
	if json.Unmarshal(cost.JSON(), &w) != nil || w.Complete || w.Usage != u || len(w.Components) != 5 {
		t.Fatal("lost scope")
	}
	b := cost.JSON()
	b[0] = 0
	if !json.Valid(cost.JSON()) {
		t.Fatal("aliased evidence")
	}
	changed := u
	changed.ActiveVersionReplicas++
	if cost.FreshFor(plan, changed, at) || cost.FreshFor(provision.Plan{}, u, at) || cost.FreshFor(plan, u, at.Add(time.Minute)) || cost.FreshFor(plan, u, at.Add(-time.Second)) {
		t.Fatal("unbound receipt")
	}
	if _, err := (PlannedProtectionServiceCost{}).Micros(plan, u, at); err == nil {
		t.Fatal("zero evidence")
	}
}
func TestPlannedProtectionServicesRefuseMissingForeignStaleAndOverflow(t *testing.T) {
	plan, catalogs, at := protectionCostFixture(t)
	for _, fault := range []string{"missing", "project", "number", "account", "region", "service", "stale"} {
		changed := map[string]PricingCatalog{}
		for k, v := range catalogs {
			changed[k] = v
		}
		c := changed[pricing.SecretManagerCatalogService]
		switch fault {
		case "missing":
			delete(changed, pricing.SecretManagerCatalogService)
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
			changed[pricing.SecretManagerCatalogService] = c
		}
		if v, err := pricePlannedProtectionServices(plan, pricing.ProtectionServiceUsage{Seconds: 1}, changed, at); err == nil || v.JSON() != nil {
			t.Fatal("partial/foreign receipt", fault)
		}
	}
	for _, u := range []pricing.ProtectionServiceUsage{{}, {Seconds: 1, SecretAccessOperations: -1}, {Seconds: math.MaxInt64, ActiveVersionReplicas: math.MaxInt64}, {Seconds: 1, SecretAccessOperations: math.MaxInt64 / 1000000, SecretRotationNotifications: math.MaxInt64 / 1000000}} {
		if v, err := pricePlannedProtectionServices(plan, u, catalogs, at); err == nil || v.JSON() != nil {
			t.Fatal("invalid or overflow receipt")
		}
	}
}

func TestObserveProtectionServicesRequiresBothCompleteCatalogs(t *testing.T) {
	plan, catalogs, at := protectionCostFixture(t)
	for _, fault := range []string{"success", "second catalog failed", "warning", "canceled", "rollback"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, _, _ := publicBootSourceClient(t)
			c.evidenceTTL = time.Minute
			script := "#!/bin/sh\ncase \"$6\" in\n"
			for _, service := range []string{pricing.LoggingCatalogService, pricing.SecretManagerCatalogService} {
				var skus []json.RawMessage
				for _, product := range []pricing.ProtectionServiceProduct{pricing.LoggingIngestion, pricing.LoggingRetention, pricing.SecretVersionReplicas, pricing.SecretAccessOperations, pricing.SecretRotationNotifications} {
					if product.Service() != service {
						continue
					}
					q, err := catalogs[service].catalog.SelectProtectionService(product, "us-central1", at)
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
				if service == pricing.SecretManagerCatalogService && fault == "second catalog failed" {
					script += "exit 1;;\n"
					continue
				}
				if service == pricing.SecretManagerCatalogService && fault == "warning" {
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
			usage := pricing.ProtectionServiceUsage{Seconds: 3600, ActiveVersionReplicas: 2, SecretAccessOperations: 10}
			got, err := c.ObservePlannedProtectionServiceCost(ctx, plan, usage)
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

func TestProtectionCostInitialEscrowCoverage(t *testing.T) {
	_, catalogs, at := protectionCostFixture(t)
	plan, _, _ := plannedCostFixture(t, func(m map[string]any) {
		e := m["spec"].(map[string]any)["host"].(map[string]any)["secretsEscrow"].(map[string]any)
		e["secretPrefix"] = "ctrldb-staging-escrow-"
		e["replicationRegions"] = []string{"us-central1", "us-east1"}
	})
	for _, replicas := range []int64{0, 4, 7, 8, 16} {
		usage := pricing.ProtectionServiceUsage{Seconds: 3600, ActiveVersionReplicas: replicas}
		cost, err := pricePlannedProtectionServices(plan, usage, catalogs, at)
		if err != nil {
			t.Fatal(err)
		}
		var wire struct {
			Complete bool                      `json:"completeDeploymentEstimate"`
			Initial  initialEscrowCostCoverage `json:"initialEscrowCoverage"`
		}
		if json.Unmarshal(cost.JSON(), &wire) != nil || wire.Complete || wire.Initial.Minimum == nil || *wire.Initial.Minimum != 8 {
			t.Fatal("missing plan-derived replica floor")
		}
		status := "insufficient"
		if replicas >= 8 {
			status = "covered"
		}
		if wire.Initial.Status != status || cost.CoversInitialEscrow(plan, usage, at) != (replicas >= 8) {
			t.Fatal("incorrect coverage", replicas)
		}
		changed := usage
		changed.ActiveVersionReplicas++
		if cost.CoversInitialEscrow(plan, changed, at) || cost.CoversInitialEscrow(plan, usage, at.Add(time.Minute)) || cost.CoversInitialEscrow(provision.Plan{}, usage, at) {
			t.Fatal("unbound coverage")
		}
	}
	unsupported, _, _ := plannedCostFixture(t)
	usage := pricing.ProtectionServiceUsage{Seconds: 3600, ActiveVersionReplicas: 100}
	cost, err := pricePlannedProtectionServices(unsupported, usage, catalogs, at)
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		Initial initialEscrowCostCoverage `json:"initialEscrowCoverage"`
	}
	if json.Unmarshal(cost.JSON(), &wire) != nil || wire.Initial.Status != "unavailable" || wire.Initial.Minimum != nil || cost.CoversInitialEscrow(unsupported, usage, at) {
		t.Fatal("unsupported escrow was treated as zero-cost coverage")
	}
}
