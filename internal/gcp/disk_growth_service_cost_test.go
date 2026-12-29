// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"math"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/pricing"
)

func TestDiskGrowthServiceCostRequiresFreshCompleteRates(t *testing.T) {
	dir, approval, now := growthSourceFixture(t)
	now = now.AddDate(0, 1, 0)
	source, err := readDiskGrowthSource(dir, approval.Scope().OperationID, now)
	if err != nil {
		t.Fatal(err)
	}
	_, catalogs, old := protectionCostFixture(t)
	_, monitoring, _ := monitoringCostFixture(t)
	catalogs[pricing.MonitoringCatalogService] = monitoring
	stale := monitoring.catalog
	for service, c := range catalogs {
		var skus []json.RawMessage
		for _, p := range []pricing.ProtectionServiceProduct{pricing.LoggingIngestion, pricing.LoggingRetention, pricing.SecretVersionReplicas, pricing.SecretAccessOperations, pricing.SecretRotationNotifications} {
			if p.Service() != service {
				continue
			}
			q, e := c.catalog.SelectProtectionService(p, c.request.Region, old)
			if e != nil {
				t.Fatal(e)
			}
			skus = append(skus, q.JSON())
		}
		if service == pricing.MonitoringCatalogService {
			for _, p := range []pricing.MonitoringProduct{pricing.MonitoringMetricVolume, pricing.MonitoringQueryUnits} {
				q, e := c.catalog.SelectMonitoring(p, c.request.Region, old)
				if e != nil {
					t.Fatal(e)
				}
				skus = append(skus, q.JSON())
			}
		}
		raw, e := json.Marshal(map[string]any{"skus": skus})
		if e != nil {
			t.Fatal(e)
		}
		c.catalog, e = pricing.ParseCatalog(service, []pricing.CatalogPage{{ObservedAt: now, Response: raw}})
		if e != nil {
			t.Fatal(e)
		}
		c.request.Account, c.request.Project = source.inputs.Account, source.inputs.Project
		c.projectNumber = source.number
		c.observedAt = now
		c.validUntil = now.Add(time.Minute)
		catalogs[service] = c
	}
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	seconds := int64(month.AddDate(0, 1, 0).Sub(month) / time.Second)
	minimum, err := source.plan.InitialDeploymentVersionReplicas(approvedAt(source.approval))
	if err != nil || minimum != 6 {
		t.Fatal(err)
	}
	recoveryOnly, err := source.plan.InitialEscrowVersionReplicas(approvedAt(source.approval))
	if err != nil || recoveryOnly >= minimum {
		t.Fatal("fixture must include application secrets", err)
	}
	u := growthServiceUsage{pricing.ProtectionServiceUsage{Seconds: seconds, LogIngestedBytes: 1 << 30, ActiveVersionReplicas: minimum, SecretAccessOperations: 2, SecretRotationNotifications: 3}, pricing.MonitoringUsage{Seconds: seconds, MetricBytes: 1 << 20, QueryUnits: 4}}
	got, err := priceDiskGrowthServices(source, u, catalogs, month, now)
	if err != nil {
		t.Fatal(err)
	}
	wantProtection := int64(6000000) + (minimum*1000000*seconds+2592000-1)/2592000
	if got.protectionMicros != wantProtection || got.monitoringMicros != 5000000 || len(got.quotes) != 7 || got.validUntil != now.Add(time.Minute) {
		t.Fatal("incorrect service totals", got.protectionMicros, got.monitoringMicros)
	}
	var receipt struct {
		Usage                      growthServiceUsage
		CompleteDeploymentEstimate bool
		InitialVersionReplicaFloor int64
		Components                 []json.RawMessage
	}
	if json.Unmarshal(got.JSON(), &receipt) != nil || receipt.Usage != u || receipt.CompleteDeploymentEstimate || receipt.InitialVersionReplicaFloor != minimum || len(receipt.Components) != 7 {
		t.Fatal("lost workload or coverage boundary")
	}
	raw := got.JSON()
	raw[0] = 0
	if !json.Valid(got.JSON()) {
		t.Fatal("receipt alias")
	}
	for _, fault := range []string{"missing catalog", "extra catalog", "account", "project", "number", "region", "service", "expired", "future", "stale underlying", "below floor", "recovery only", "negative logs", "negative queries", "different interval", "different month", "overflow", "zero missing SKU"} {
		t.Run(fault, func(t *testing.T) {
			copied := map[string]PricingCatalog{}
			for k, v := range catalogs {
				copied[k] = v
			}
			usage, m := u, month
			c := copied[pricing.MonitoringCatalogService]
			switch fault {
			case "account":
				c.request.Account = "foreign@example.invalid"
			case "project":
				c.request.Project = "other-project"
			case "number":
				c.projectNumber = "999999999999"
			case "region":
				c.request.Region = "us-east1"
			case "service":
				c.request.Service = pricing.ComputeCatalogService
			case "expired":
				c.validUntil = now
			case "future":
				c.observedAt = now.Add(time.Second)
			case "stale underlying":
				c.catalog = stale
			case "below floor":
				usage.Protection.ActiveVersionReplicas = minimum - 1
			case "recovery only":
				usage.Protection.ActiveVersionReplicas = recoveryOnly
			case "negative logs":
				usage.Protection.LogIngestedBytes = -1
			case "negative queries":
				usage.Monitoring.QueryUnits = -1
			case "different interval":
				usage.Protection.Seconds--
			case "different month":
				m = m.AddDate(0, 1, 0)
			case "overflow":
				usage.Monitoring.QueryUnits = math.MaxInt64
			case "zero missing SKU":
				usage.Monitoring.MetricBytes, usage.Monitoring.QueryUnits = 0, 0
				c.catalog = pricing.Catalog{}
			}
			copied[pricing.MonitoringCatalogService] = c
			if fault == "missing catalog" {
				delete(copied, pricing.LoggingCatalogService)
			}
			if fault == "extra catalog" {
				copied[pricing.ComputeCatalogService] = c
			}
			if result, e := priceDiskGrowthServices(source, usage, copied, m, now); e == nil || result.JSON() != nil {
				t.Fatal("invalid workload or rates accepted")
			}
		})
	}
	u.Monitoring.MetricBytes, u.Monitoring.QueryUnits = 0, 0
	zero, err := priceDiskGrowthServices(source, u, catalogs, month, now)
	if err != nil || zero.monitoringMicros != 0 || len(zero.quotes) != 7 {
		t.Fatal("explicit zero usage lost rates", err)
	}
	short := catalogs[pricing.LoggingCatalogService]
	short.validUntil = now.Add(time.Second)
	catalogs[pricing.LoggingCatalogService] = short
	got, err = priceDiskGrowthServices(source, u, catalogs, month, now)
	if err != nil || got.validUntil != short.validUntil {
		t.Fatal("quote expiry widened", err)
	}
}
