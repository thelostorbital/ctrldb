// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"math"
	"testing"
	"time"
)

func TestDiskGrowthRestoreCostUsesExpandedCapacityAndFullLifetimes(t *testing.T) {
	dir, approval, now := growthSourceFixture(t)
	now = now.AddDate(0, 1, 0)
	source, err := readDiskGrowthSource(dir, approval.Scope().OperationID, now)
	if err != nil {
		t.Fatal(err)
	}
	_, _, catalog := plannedCostFixture(t)
	// Reparse fixture provider pages at the new test observation time. Updating
	// only the wrapper time would correctly leave the underlying catalog stale.
	skus := []json.RawMessage{}
	for _, product := range []pricing.InfrastructureProduct{pricing.E2Core, pricing.E2Memory, pricing.ZonalBalancedDisk} {
		q, e := catalog.SelectInfrastructure(product, catalog.observedAt)
		if e != nil {
			t.Fatal(e)
		}
		skus = append(skus, q.quote.JSON())
	}
	page, e := json.Marshal(map[string]any{"skus": skus})
	if e != nil {
		t.Fatal(e)
	}
	catalog.catalog, e = pricing.ParseCatalog(pricing.ComputeCatalogService, []pricing.CatalogPage{{ObservedAt: now, Response: page}})
	if e != nil {
		t.Fatal(e)
	}
	// Synthetic current observation of the fixture catalog; no provider claim.
	catalog.request.Account, catalog.request.Project, catalog.request.Region = source.inputs.Account, source.inputs.Project, source.inputs.Region
	catalog.projectNumber = source.number
	catalog.observedAt = now
	catalog.validUntil = now.Add(30 * time.Minute)
	var plan struct{ PricingShape observation.MachineType }
	if json.Unmarshal(source.plan.JSON(), &plan) != nil {
		t.Fatal("plan")
	}
	files, _ := json.Marshal(source.files)
	shape := diskGrowthPricingShape{backupHash(files), plan.PricingShape, now, now.Add(time.Minute)}
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	oldSize, newSize := source.data.SizeGiB, source.data.SizeGiB+25

	u := RestoreComputeUsage{Runs: 2, ComputeSecondsPerRun: 3600, DiskSecondsPerRun: 40 * 86400}
	got, err := priceDiskGrowthRestore(source, shape, catalog, oldSize, newSize, u, month, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.costs) != 4 || got.micros <= 0 || got.validUntil != shape.ValidUntil || got.usage != u {
		t.Fatal("restore binding")
	}
	var total int64
	for i, c := range got.costs {
		duration := u.ComputeSecondsPerRun
		if i >= 2 {
			duration = u.DiskSecondsPerRun
		}
		if c.usage.Seconds != duration || !c.FreshAt(now) {
			t.Fatal("lifetime clipped")
		}
		if i == 3 && c.usage.Capacity != newSize {
			t.Fatal("restore disk omitted expansion")
		}
		total += c.micros * u.Runs
	}
	if got.micros != total {
		t.Fatal("run multiplication")
	}
	// Fictional PD tariff is $0.10/GiB per 30-day month; a forty-day
	// disk lifetime is charged in full even when this month is shorter.
	wantDisk := (newSize*100000*u.DiskSecondsPerRun + 2592000 - 1) / 2592000
	if got.costs[3].micros != wantDisk {
		t.Fatal("disk tail underpriced", got.costs[3].micros, wantDisk)
	}
	base, err := priceDiskGrowthInfrastructure(source, shape, catalog, oldSize, newSize, month, now)
	if err != nil || !bytes.Equal(base.JSON(), got.base.JSON()) {
		t.Fatal("primary estimate diverged", err)
	}
	var receipt struct {
		SourceSHA256               string
		Usage                      RestoreComputeUsage
		RestoredDataGiB            int64
		Base                       json.RawMessage
		Components                 []json.RawMessage
		CompleteDeploymentEstimate bool
	}
	if json.Unmarshal(got.JSON(), &receipt) != nil || receipt.SourceSHA256 != shape.SourceSHA256 || receipt.Usage != u || receipt.RestoredDataGiB != newSize || !bytes.Equal(receipt.Base, base.JSON()) || len(receipt.Components) != 4 || receipt.CompleteDeploymentEstimate {
		t.Fatal("lost forecast bindings")
	}
	raw := got.JSON()
	raw[0] = 0
	if !json.Valid(got.JSON()) {
		t.Fatal("receipt alias")
	}
	for _, fault := range []string{"negative runs", "short compute", "disk before compute", "overflow runs", "overflow lifetime", "stale catalog", "missing zero rate", "foreign number", "stale shape", "source digest", "same size", "nil source"} {
		t.Run(fault, func(t *testing.T) {
			usage := u
			c := catalog
			sh := shape
			s := source
			size := newSize
			switch fault {
			case "negative runs":
				usage.Runs = -1
			case "short compute":
				usage.ComputeSecondsPerRun = 59
			case "disk before compute":
				usage.DiskSecondsPerRun = usage.ComputeSecondsPerRun - 1
			case "overflow runs":
				usage.Runs = math.MaxInt64
			case "overflow lifetime":
				usage.DiskSecondsPerRun = math.MaxInt64
			case "stale catalog":
				c.validUntil = now
			case "missing zero rate":
				usage.Runs = 0
				c.catalog = pricing.Catalog{}
			case "foreign number":
				c.projectNumber = "999999999999"
			case "stale shape":
				sh.ValidUntil = now
			case "source digest":
				sh.SourceSHA256 = ""
			case "same size":
				size = oldSize
			case "nil source":
				s = nil
			}
			if result, e := priceDiskGrowthRestore(s, sh, c, oldSize, size, usage, month, now); e == nil || result.JSON() != nil {
				t.Fatal("invalid restore cost accepted")
			}
		})
	}
	u.Runs = 0
	zero, err := priceDiskGrowthRestore(source, shape, catalog, oldSize, newSize, u, month, now)
	if err != nil || zero.micros != 0 || len(zero.costs) != 4 {
		t.Fatal("zero skipped costs", err)
	}
	catalog.validUntil = now.Add(time.Second)
	short, err := priceDiskGrowthRestore(source, shape, catalog, oldSize, newSize, u, month, now)
	if err != nil || short.validUntil != catalog.validUntil {
		t.Fatal("expiry widened", err)
	}
}
