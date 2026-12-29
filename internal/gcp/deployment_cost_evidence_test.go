// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/host"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/pricing"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func deploymentCostPartsFixture(t *testing.T, duration ...int64) (provision.Plan, DeploymentCostComponents, string, time.Time) {
	return deploymentCostPartsFixtureOptions(t, false, duration...)
}
func deploymentCostPartsFixtureOptions(t *testing.T, withMetadata bool, duration ...int64) (provision.Plan, DeploymentCostComponents, string, time.Time) {
	return deploymentCostPartsFixtureConfigured(t, withMetadata, nil, duration...)
}
func deploymentCostPartsFixtureConfigured(t *testing.T, withMetadata bool, executor *provision.HostExecutorReview, duration ...int64) (provision.Plan, DeploymentCostComponents, string, time.Time) {
	t.Helper()
	seconds := int64(3600)
	if len(duration) > 0 {
		seconds = duration[0]
	}
	p, inventory, compute := plannedCostFixtureWithExecutor(t, withMetadata, executor, func(m map[string]any) {
		if executor != nil {
			spec := m["spec"].(map[string]any)
			spec["mongodb"].(map[string]any)["imageDigest"] = strings.SplitN(host.MongoImage, "@", 2)[1]
			pbm := spec["pbm"].(map[string]any)
			pbm["imageDigest"] = strings.SplitN(host.PBMImage, "@", 2)[1]
			// The supported PBM profile is required for protected storage review.
			pbm["backup"].(map[string]any)["parallelCollections"] = 1
			pbm["replication"].(map[string]any)["drVersioning"].(map[string]any)["noncurrentRetentionDays"] = 60
		}
		if len(duration) > 0 {
			m["spec"].(map[string]any)["policy"].(map[string]any)["costCeilingUSDPerMonth"] = 10000
		}
		m["spec"].(map[string]any)["host"].(map[string]any)["secretsEscrow"].(map[string]any)["secretPrefix"] = "ctrldb-staging-escrow-"
	})
	at := fixedClock()
	lifetime := time.Minute
	if providerLatency() > 0 {
		// Live quotes stay valid 60 minutes (owner decision 2026-10-07).
		lifetime = time.Hour
	}
	catalogLifetime := func(c PricingCatalog) PricingCatalog {
		// Synthetic catalogs were parsed at this same fixture origin. Choose
		// a one-minute lifetime so real-time workflows must observe new prices.
		if executor != nil {
			c.validUntil = c.observedAt.Add(lifetime)
		}
		return c
	}
	catalogLifetimes := func(values map[string]PricingCatalog) map[string]PricingCatalog {
		for name, c := range values {
			values[name] = catalogLifetime(c)
		}
		return values
	}
	compute = catalogLifetime(compute)
	var parts DeploymentCostComponents
	var err error
	check := func(stage string) {
		t.Helper()
		if err != nil {
			t.Fatal(stage, err)
		}
	}
	parts.Infrastructure, err = bindPlannedInfrastructureCost(p, inventory, compute, seconds, at, at.Add(lifetime))
	check("infrastructure")
	forecast := fourBucketForecast(t, p, at, 20)
	var forecastWire map[string]any
	_ = json.Unmarshal(forecast.JSON(), &forecastWire)
	forecastWire["seconds"] = seconds
	forecastRaw, _ := json.Marshal(forecastWire)
	forecast, err = provision.ParseStorageForecast(forecastRaw, p, at)
	check("forecast duration")
	_, home, _ := plannedStorageFixture(t)
	parts.Storage, err = priceStorageForecast(p, forecast, seconds, catalogLifetimes(storageForecastCatalogs(t, p, home, at)), at)
	check("storage")
	review, err := p.Review(at)
	check("review")
	raw, err := json.Marshal(map[string]any{"schema": "BackupGrowthForecastV1", "planSha256": review.DocumentSHA256, "seconds": seconds, "startingHomeBytes": 0, "startingDRBytes": 0, "baseBackupCount": 1, "bytesPerBaseBackup": 1024, "pitrBytes": 1, "otherNewBytes": 0})
	check("growth wire")
	growth, err := provision.ParseBackupGrowthForecast(raw, p, at)
	check("growth")
	parts.Storage, err = parts.Storage.WithBackupGrowth(p, forecast, growth, seconds, 1025, at)
	check("growth coverage")
	_, copyCatalog, _ := plannedCopyFixture(t)
	copyCatalog = catalogLifetime(copyCatalog)
	parts.Copy, err = copyCatalog.PricePlannedStorageCopy(p, seconds, 1025, at)
	check("copy")
	_, internetCatalog := internetCostFixture(t)
	internetCatalog = catalogLifetime(internetCatalog)
	parts.Internet, err = internetCatalog.PricePlannedInternet(p, seconds, 1024, at)
	check("internet")
	parts.Restore, err = compute.PricePlannedRestore(p, parts.Infrastructure, RestoreComputeUsage{Runs: 1, ComputeSecondsPerRun: 300, DiskSecondsPerRun: 600}, seconds, at)
	check("restore")
	_, serviceCatalogs, _ := protectionCostFixture(t)
	serviceCatalogs = catalogLifetimes(serviceCatalogs)
	parts.Services, err = pricePlannedProtectionServices(p, pricing.ProtectionServiceUsage{Seconds: seconds, ActiveVersionReplicas: 4, LogIngestedBytes: 1024}, serviceCatalogs, at)
	check("services")
	_, monitoringCatalog, _ := monitoringCostFixture(t)
	monitoringCatalog = catalogLifetime(monitoringCatalog)
	parts.Monitoring, err = pricePlannedMonitoring(p, pricing.MonitoringUsage{Seconds: seconds, MetricBytes: 1024, QueryUnits: 1}, monitoringCatalog, at)
	check("monitoring")
	_, archiveCatalog, _ := archiveCostFixture(t)
	archiveCatalog = catalogLifetime(archiveCatalog)
	parts.Archive, err = pricePlannedAuditArchive(p, pricing.RegionalArchiveUsage{Seconds: seconds}, archiveCatalog, at)
	check("archive")
	_, networkCatalogs, _ := networkLogCostFixture(t)
	networkCatalogs = catalogLifetimes(networkCatalogs)
	parts.NetworkLogs, err = pricePlannedNetworkLogs(p, pricing.NetworkLogUsage{Seconds: seconds, GeneratedBytes: 1, StoredBytes: 1}, networkCatalogs, at)
	check("network logs")
	_, transferCatalog, _, _ := computeTransferCostFixture(t)
	transferCatalog = catalogLifetime(transferCatalog)
	parts.Transfer, err = transferCatalog.PricePlannedComputeTransfer(p, computeTransferForecastForTest(t, p, seconds), seconds, at)
	check("transfer")
	_, natCatalog, _ := plannedNATFixture(t)
	natCatalog = catalogLifetime(natCatalog)
	parts.NAT, err = natCatalog.PricePlannedPublicNAT(p, pricing.PublicNATUsage{Seconds: seconds, AssignedVMs: 2, ExternalIPs: 1, OutboundBytes: 1024}, at)
	check("nat")
	return p, parts, compute.projectNumber, at
}

func TestDeploymentCostEvidenceRequiresAllGroupsAndCommonScope(t *testing.T) {
	p, parts, number, at := deploymentCostPartsFixture(t)
	good, err := bindDeploymentCostEvidence(p, number, 3600, parts, at)
	if err != nil || good.micros <= 0 || !good.freshFor(p, number, 3600, at) || parts.Check(p, 3600, at) != nil {
		t.Fatal("complete component evidence", err)
	}
	var wire struct {
		CompleteDeploymentEstimate bool
		Components                 []json.RawMessage
	}
	if json.Unmarshal(good.JSON(), &wire) != nil || wire.CompleteDeploymentEstimate || len(wire.Components) != 11 {
		t.Fatal("component evidence overclaimed completeness")
	}
	raw := good.JSON()
	raw[0] = 0
	if !json.Valid(good.JSON()) {
		t.Fatal("aliased evidence")
	}
	if good.freshFor(p, number, 3601, at) || good.freshFor(p, "987654321", 3600, at) || good.freshFor(p, number, 3600, at.Add(-time.Nanosecond)) || good.freshFor(p, number, 3600, good.validUntil) {
		t.Fatal("unbound evidence")
	}
	missing := map[string]func(*DeploymentCostComponents){
		"compute":      func(v *DeploymentCostComponents) { v.Infrastructure = PlannedInfrastructureCost{} },
		"storage":      func(v *DeploymentCostComponents) { v.Storage = StorageForecastCost{} },
		"copy":         func(v *DeploymentCostComponents) { v.Copy = PlannedStorageCopyCost{} },
		"internet":     func(v *DeploymentCostComponents) { v.Internet = PlannedInternetCost{} },
		"restore":      func(v *DeploymentCostComponents) { v.Restore = PlannedRestoreCost{} },
		"services":     func(v *DeploymentCostComponents) { v.Services = PlannedProtectionServiceCost{} },
		"monitoring":   func(v *DeploymentCostComponents) { v.Monitoring = PlannedMonitoringCost{} },
		"archive":      func(v *DeploymentCostComponents) { v.Archive = PlannedAuditArchiveCost{} },
		"network logs": func(v *DeploymentCostComponents) { v.NetworkLogs = PlannedNetworkLogCost{} },
		"transfer":     func(v *DeploymentCostComponents) { v.Transfer = PlannedComputeTransferCost{} },
		"nat":          func(v *DeploymentCostComponents) { v.NAT = PlannedPublicNATCost{} },
	}
	for name, mutate := range missing {
		t.Run("missing "+name, func(t *testing.T) {
			v := parts
			mutate(&v)
			if got, err := bindDeploymentCostEvidence(p, number, 3600, v, at); err == nil || len(got.JSON()) > 0 {
				t.Fatal("missing group admitted")
			}
			if v.Check(p, 3600, at) == nil {
				t.Fatal("public component check accepted missing group")
			}
		})
	}
	for _, fault := range []string{"project-number", "foreign-quote", "account", "plan", "duration", "service-duration", "missing-growth", "copy-undercoverage", "escrow-undercoverage", "nat-undercoverage", "restore-tail", "internet-undercoverage", "overflow", "stale", "future"} {
		t.Run(fault, func(t *testing.T) {
			v, n, seconds, now := parts, number, int64(3600), at
			v.Services.quotes = append([]PricingQuote(nil), parts.Services.quotes...)
			catalogs := map[string]PricingCatalog{}
			for _, q := range parts.Services.quotes {
				catalogs[q.catalog.request.Service] = q.catalog
			}
			var priceErr error
			switch fault {
			case "project-number":
				n = "987654321"
			case "foreign-quote":
				for key, c := range catalogs {
					c.projectNumber = "987654321"
					catalogs[key] = c
				}
				v.Services, priceErr = pricePlannedProtectionServices(p, parts.Services.usage, catalogs, at)
			case "account":
				v.Services.quotes[0].catalog.request.Account = "other@example.invalid"
			case "plan":
				v.Copy.planHash = "other"
			case "duration":
				seconds = 3601
			case "service-duration":
				usage := parts.Services.usage
				usage.Seconds = 60
				v.Services, priceErr = pricePlannedProtectionServices(p, usage, catalogs, at)
			case "missing-growth":
				v.Storage.growth = nil
			case "copy-undercoverage":
				v.Copy, priceErr = parts.Copy.quote.catalog.PricePlannedStorageCopy(p, 3600, 1, at)
			case "escrow-undercoverage":
				usage := parts.Services.usage
				usage.ActiveVersionReplicas = 3
				v.Services, priceErr = pricePlannedProtectionServices(p, usage, catalogs, at)
			case "nat-undercoverage":
				usage := parts.NAT.usage
				usage.AssignedVMs = 1
				v.NAT, priceErr = parts.NAT.cost.quotes[0].catalog.PricePlannedPublicNAT(p, usage, at)
			case "restore-tail":
				usage := parts.Restore.usage
				usage.ComputeSecondsPerRun = 7200
				usage.DiskSecondsPerRun = 7200
				v.Restore, priceErr = parts.Restore.costs[0].quote.catalog.PricePlannedRestore(p, parts.Infrastructure, usage, 3600, at)
			case "internet-undercoverage":
				v.Internet, priceErr = parts.Internet.quotes[0].catalog.PricePlannedInternet(p, 3600, 1, at)
			case "overflow":
				v.Monitoring.micros = math.MaxInt64
			case "stale":
				now = good.validUntil
			case "future":
				now = at.Add(-time.Second)
			}
			if priceErr != nil {
				t.Fatal("individually valid component could not be constructed", priceErr)
			}
			if got, err := bindDeploymentCostEvidence(p, n, seconds, v, now); err == nil || len(got.JSON()) > 0 {
				t.Fatal("invalid evidence admitted", fault)
			}
			if fault != "project-number" && v.Check(p, seconds, now) == nil {
				t.Fatal("public component check accepted inconsistent forecast", fault)
			}
		})
	}
	// A narrower component lifetime must remain the bound on the whole evidence.
	narrowed := parts
	narrowed.Monitoring.validUntil = at.Add(5 * time.Second)
	got, err := bindDeploymentCostEvidence(p, number, 3600, narrowed, at)
	if err != nil || !got.validUntil.Equal(narrowed.Monitoring.validUntil) || got.freshFor(p, number, 3600, narrowed.Monitoring.validUntil) {
		t.Fatal("component expiry widened", err)
	}
}

func TestRestoreNATVMTimeCoverage(t *testing.T) {
	for _, tc := range []struct {
		name                               string
		seconds, runs, compute, disks, vms int64
		want                               bool
	}{
		{"primary only", 3600, 0, 60, 60, 1, true},
		{"restore exactly covered", 3600, 1, 3600, 7200, 2, true},
		{"restore exceeds window", 3600, 1, 7200, 7200, 2, false},
		{"tail covered", 3600, 1, 7200, 10800, 3, true},
		{"multiple runs exact", 3600, 2, 1800, 1800, 2, true},
		{"multiple runs short", 3600, 2, 1801, 1801, 2, false},
		{"restore needs second VM", 3600, 1, 60, 60, 1, false},
		{"invalid restore", 3600, 1, 120, 60, 2, false},
		{"no primary", 3600, 0, 60, 60, 0, false},
		{"short interval", 59, 0, 60, 60, 1, false},
		{"outside NAT profile", 3600, 1, 60, 60, 33, false},
		{"above int64 exact", math.MaxInt64, 1, math.MaxInt64, math.MaxInt64, 2, true},
		{"above int64 insufficient", math.MaxInt64, 32, math.MaxInt64, math.MaxInt64, 32, false},
		{"multiplication overflow", 3600, math.MaxInt64, math.MaxInt64, math.MaxInt64, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			restore := RestoreComputeUsage{Runs: tc.runs, ComputeSecondsPerRun: tc.compute, DiskSecondsPerRun: tc.disks}
			nat := pricing.PublicNATUsage{Seconds: tc.seconds, AssignedVMs: tc.vms, ExternalIPs: 1}
			if got := restore.NATVMTimeCoveredBy(nat); got != tc.want {
				t.Fatal("incorrect primary/restore VM-time coverage", got)
			}
		})
	}
}
