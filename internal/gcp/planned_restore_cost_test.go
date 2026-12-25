// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"math"
	"testing"
	"time"
)

func restoreCostFixture(t *testing.T) (provision.Plan, PricingCatalog, PlannedInfrastructureCost) {
	t.Helper()
	p, inventory, c := plannedCostFixture(t)
	base, err := bindPlannedInfrastructureCost(p, inventory, c, 3600, fixedClock(), fixedClock().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	return p, c, base
}
func TestPlannedRestoreChargesFullDiskLifetimeAndEachRun(t *testing.T) {
	p, c, base := restoreCostFixture(t)
	at := fixedClock()
	u := RestoreComputeUsage{Runs: 2, ComputeSecondsPerRun: 300, DiskSecondsPerRun: 600}
	v, err := c.PricePlannedRestore(p, base, u, 3600, at)
	if err != nil {
		t.Fatal(err)
	}
	// Two runs: each has 2 vCPU and 8 GiB RAM for 300s at $0.10/unit-hour,
	// plus 20 GiB boot and 100 GiB data for 600s at $0.10/GiB-month (720h).
	// Round each per-run component upward before multiplying by runs.
	amount, err := v.Micros(p, u, 3600, at)
	if err != nil || amount != 172224 {
		t.Fatal(amount, err)
	}
	var w struct {
		Complete   bool `json:"completeDeploymentEstimate"`
		Usage      RestoreComputeUsage
		Components []struct {
			ResourceID string
			PerRun     struct{ Usage pricing.InfrastructureUsage }
			Total      int64 `json:"amountMicros"`
		}
	}
	if json.Unmarshal(v.JSON(), &w) != nil || w.Complete || w.Usage != u || len(w.Components) != 4 {
		t.Fatal("lost assumptions")
	}
	for i, x := range w.Components {
		want := int64(300)
		if i >= 2 {
			want = 600
		}
		if x.PerRun.Usage.Seconds != want {
			t.Fatal("disk/compute lifetime conflated")
		}
	}
	doubled := u
	doubled.Runs = 4
	more, err := c.PricePlannedRestore(p, base, doubled, 3600, at)
	if err != nil || more.micros != 2*amount {
		t.Fatal("run count ignored", err)
	}
	zero := u
	zero.Runs = 0
	none, err := c.PricePlannedRestore(p, base, zero, 3600, at)
	if err != nil || none.micros != 0 || len(none.costs) != 4 {
		t.Fatal("zero forecast lost rates", err)
	}
	if v.FreshFor(p, doubled, 3600, at) || v.FreshFor(p, u, 3601, at) || v.FreshFor(p, u, 3600, at.Add(-time.Second)) || v.FreshFor(p, u, 3600, base.validUntil) || v.FreshFor(provision.Plan{}, u, 3600, at) {
		t.Fatal("unbound result")
	}
	raw := v.JSON()
	raw[0] = 0
	if !json.Valid(v.JSON()) {
		t.Fatal("mutable receipt")
	}
}
func TestPlannedRestoreRejectsUnsupportedUsageScopeAndOverflow(t *testing.T) {
	p, c, base := restoreCostFixture(t)
	at := fixedClock()
	valid := RestoreComputeUsage{Runs: 1, ComputeSecondsPerRun: 60, DiskSecondsPerRun: 60}
	for _, u := range []RestoreComputeUsage{{}, {Runs: -1, ComputeSecondsPerRun: 60, DiskSecondsPerRun: 60}, {Runs: 1, ComputeSecondsPerRun: 59, DiskSecondsPerRun: 60}, {Runs: 1, ComputeSecondsPerRun: 120, DiskSecondsPerRun: 119}, {Runs: math.MaxInt64, ComputeSecondsPerRun: 60, DiskSecondsPerRun: 60}, {Runs: 120000000000000, ComputeSecondsPerRun: 300, DiskSecondsPerRun: 600}, {Runs: 1, ComputeSecondsPerRun: math.MaxInt64, DiskSecondsPerRun: math.MaxInt64}} {
		if v, err := c.PricePlannedRestore(p, base, u, 3600, at); err == nil || v.JSON() != nil {
			t.Fatal("invalid/overflow usage accepted", u)
		}
	}
	for _, fault := range []string{"account", "project", "number", "region", "service", "stale", "base", "interval", "base expiry"} {
		changed := c
		b := base
		seconds := int64(3600)
		switch fault {
		case "account":
			changed.request.Account = "other@example.invalid"
		case "project":
			changed.request.Project = "other-project"
		case "number":
			changed.projectNumber = "987654321"
		case "region":
			changed.request.Region = "us-east1"
		case "service":
			changed.request.Service = pricing.StorageCatalogService
		case "stale":
			changed.validUntil = at
		case "base":
			b = PlannedInfrastructureCost{}
		case "interval":
			seconds++
		case "base expiry":
			b.validUntil = at
		}
		if v, err := changed.PricePlannedRestore(p, b, valid, seconds, at); err == nil || v.JSON() != nil {
			t.Fatal("foreign/partial forecast", fault)
		}
	}
}
func TestObserveRestoreRejectsBeforeProviderWithoutCurrentBase(t *testing.T) {
	p, _, base := restoreCostFixture(t)
	for _, fault := range []string{"zero base", "expired", "canceled", "invalid usage"} {
		c, sdk, _ := pricingSessionFixture(t)
		u := RestoreComputeUsage{Runs: 1, ComputeSecondsPerRun: 60, DiskSecondsPerRun: 60}
		b := base
		ctx, cancel := context.WithCancel(context.Background())
		switch fault {
		case "zero base":
			b = PlannedInfrastructureCost{}
		case "expired":
			c.clock = func() time.Time { return base.validUntil }
		case "canceled":
			cancel()
		case "invalid usage":
			u.Runs = -1
		}
		v, err := c.ObservePlannedRestoreCost(ctx, p, b, u, 3600)
		cancel()
		if err == nil || v.JSON() != nil || len(commandLog(t, sdk)) != 0 {
			t.Fatal("invalid restore forecast reached provider", fault)
		}
	}
}
