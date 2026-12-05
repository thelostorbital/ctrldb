// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/pricing"
)

func TestDiskGrowthInfrastructureCostFreshRatesForExpiredApply(t *testing.T) {
	dir, approval, now := growthSourceFixture(t)
	now = now.AddDate(0, 1, 0)
	source, err := readDiskGrowthSource(dir, approval.Scope().OperationID, now)
	if err != nil {
		t.Fatal(err)
	}
	_, _, catalog := plannedCostFixture(t)
	staleCatalog := catalog.catalog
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
	got, err := priceDiskGrowthInfrastructure(source, shape, catalog, oldSize, newSize, month, now)
	if err != nil {
		t.Fatal(err)
	}
	seconds := int64(month.AddDate(0, 1, 0).Sub(month) / time.Second)
	// Fixture PD rate is $0.10/GiB per 720-hour month, rounded up to micros.
	wantIncrement := (25*100000*seconds + 30*86400 - 1) / (30 * 86400)
	if len(got.current) != 4 || got.incrementMicros != wantIncrement || got.currentMicros <= 0 || got.validUntil != shape.ValidUntil {
		t.Fatal("incorrect component price or expiry", got.currentMicros, got.incrementMicros)
	}
	for _, c := range got.current {
		if !c.FreshAt(now) || c.usage.Seconds != seconds || c.quote.catalog.projectNumber != source.number {
			t.Fatal("lost original quote")
		}
	}
	var receipt struct {
		CompleteDeploymentEstimate bool
		SourceSHA256               string
		Current                    []json.RawMessage
		Increment                  json.RawMessage
		Seconds                    int64
	}
	if json.Unmarshal(got.JSON(), &receipt) != nil || receipt.CompleteDeploymentEstimate || receipt.SourceSHA256 != shape.SourceSHA256 || len(receipt.Current) != 4 || len(receipt.Increment) == 0 || receipt.Seconds != seconds {
		t.Fatal("invalid partial receipt")
	}
	raw := got.JSON()
	raw[0] = 0
	if !json.Valid(got.JSON()) {
		t.Fatal("aliased receipt")
	}
	if review, e := source.plan.Review(now); e != nil || review.Validity == "current" {
		t.Fatal("old plan validity changed", e)
	}
	for _, fault := range []string{"account", "project", "project number", "region", "service", "expired quote", "stale underlying catalog", "future quote", "expired shape", "future shape", "source digest", "shape", "same size", "shrink", "below original", "oversize", "month day", "month future", "month past"} {
		t.Run(fault, func(t *testing.T) {
			c, s, m, old, next := catalog, shape, month, oldSize, newSize
			switch fault {
			case "account":
				c.request.Account = "foreign@example.invalid"
			case "project":
				c.request.Project = "other-project"
			case "project number":
				c.projectNumber = "999999999999"
			case "region":
				c.request.Region = "us-east1"
			case "service":
				c.request.Service = "services/AAAA-BBBB-CCCC"
			case "stale underlying catalog":
				c.catalog = staleCatalog
			case "expired quote":
				c.validUntil = now
			case "future quote":
				c.observedAt = now.Add(time.Second)
			case "expired shape":
				s.ValidUntil = now
			case "future shape":
				s.ObservedAt = now.Add(time.Second)
			case "source digest":
				s.SourceSHA256 = ""
			case "shape":
				s.Machine.MemoryMiB++
			case "same size":
				next = old
			case "shrink":
				next = old - 1
			case "below original":
				old--
			case "oversize":
				next = 65537
			case "month day":
				m = m.AddDate(0, 0, 1)
			case "month future":
				m = m.AddDate(0, 1, 0)
			case "month past":
				m = m.AddDate(0, -1, 0)
			}
			if result, e := priceDiskGrowthInfrastructure(source, s, c, old, next, m, now); e == nil || result.JSON() != nil {
				t.Fatal("invalid pricing inputs accepted")
			}
		})
	}
	// A shorter quote must shorten the result; shape freshness cannot widen it.
	catalog.validUntil = now.Add(10 * time.Second)
	short, err := priceDiskGrowthInfrastructure(source, shape, catalog, oldSize, newSize, month, now)
	if err != nil || short.validUntil != catalog.validUntil {
		t.Fatal("quote lifetime widened", err)
	}
}
