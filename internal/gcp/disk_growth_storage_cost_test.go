// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"math"
	"testing"
	"time"
)

func TestDiskGrowthStorageCostRequiresEveryBucketAndBilledState(t *testing.T) {
	dir, approval, now := growthSourceFixture(t)
	now = now.AddDate(0, 1, 0)
	source, err := readDiskGrowthSource(dir, approval.Scope().OperationID, now)
	if err != nil {
		t.Fatal(err)
	}
	old, oldAt := storageCostCatalog(t, nil)
	var skus []json.RawMessage
	for _, p := range []pricing.RegionalStorageProduct{pricing.RegionalStandardCapacity, pricing.RegionalStandardClassA, pricing.RegionalStandardClassB} {
		q, e := old.SelectRegionalStandardStorage(p, oldAt)
		if e != nil {
			t.Fatal(e)
		}
		skus = append(skus, q.quote.JSON())
	}
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	seconds := int64(month.AddDate(0, 1, 0).Sub(month) / time.Second)
	profiles, err := source.plan.StorageProfiles(approvedAt(source.approval))
	if err != nil {
		t.Fatal(err)
	}
	usage := map[string]pricing.RegionalStandardStorageUsage{}
	catalogs := map[PricingCatalogRequest]PricingCatalog{}
	for _, p := range profiles {
		usage[p.ResourceID] = pricing.RegionalStandardStorageUsage{Seconds: seconds, LiveBytes: 1 << 30, NoncurrentBytes: 2 << 30, SoftDeletedBytes: 3 << 30, ClassAOperations: 2, ClassBOperations: 3}
		// Retarget synthetic regional rates to each fictional bucket region.
		var regionSKUs []map[string]any
		for _, s := range skus {
			var row map[string]any
			if json.Unmarshal(s, &row) != nil {
				t.Fatal("fixture SKU")
			}
			row["serviceRegions"] = []string{p.Location}
			row["geoTaxonomy"] = map[string]any{"type": "REGIONAL", "regions": []string{p.Location}}
			regionSKUs = append(regionSKUs, row)
		}
		raw, e := json.Marshal(map[string]any{"skus": regionSKUs})
		if e != nil {
			t.Fatal(e)
		}
		parsed, e := pricing.ParseCatalog(pricing.StorageCatalogService, []pricing.CatalogPage{{ObservedAt: now, Response: raw}})
		if e != nil {
			t.Fatal(e)
		}
		r := PricingCatalogRequest{Account: source.inputs.Account, Project: p.Project, Region: p.Location, Service: pricing.StorageCatalogService}
		catalogs[r] = PricingCatalog{request: r, projectNumber: source.number, catalog: parsed, observedAt: now, validUntil: now.Add(time.Minute)}
	}
	got, err := priceDiskGrowthStorage(source, usage, catalogs, month, now)
	if err != nil {
		t.Fatal(err)
	}
	want := int64(len(profiles)) * (5000000 + (6*1000000*seconds+2592000-1)/2592000)
	if got.micros != want || len(got.costs) != len(profiles) || got.validUntil != now.Add(time.Minute) {
		t.Fatal("lost billed states or buckets", got.micros, want)
	}
	var receipt struct {
		SourceSHA256               string
		CompleteDeploymentEstimate bool
		Components                 []json.RawMessage
	}
	basis, err := growthStorageInputs(source, usage, month, now)
	if err != nil || json.Unmarshal(got.JSON(), &receipt) != nil || receipt.SourceSHA256 != basis.sourceSHA || receipt.CompleteDeploymentEstimate || len(receipt.Components) != len(profiles) {
		t.Fatal("lost bindings")
	}
	raw := got.JSON()
	raw[0] = 0
	if !json.Valid(got.JSON()) {
		t.Fatal("receipt aliases")
	}
	for _, fault := range []string{"missing bucket", "extra bucket", "duration", "negative", "overflow", "missing catalog", "extra catalog", "account", "project", "number", "region", "service", "expired", "future", "old inner catalog", "missing zero rate", "month"} {
		t.Run(fault, func(t *testing.T) {
			u := map[string]pricing.RegionalStandardStorageUsage{}
			for k, v := range usage {
				u[k] = v
			}
			cs := map[PricingCatalogRequest]PricingCatalog{}
			for k, v := range catalogs {
				cs[k] = v
			}
			id := profiles[0].ResourceID
			r := basis.requests[0]
			c := cs[r]
			v := u[id]
			m := month
			switch fault {
			case "missing bucket":
				delete(u, id)
			case "extra bucket":
				u["foreign"] = v
			case "duration":
				v.Seconds--
			case "negative":
				v.SoftDeletedBytes = -1
			case "overflow":
				v.ClassAOperations = math.MaxInt64
			case "account":
				c.request.Account = "foreign@example.invalid"
			case "project":
				c.request.Project = "foreign-project"
			case "number":
				c.projectNumber = "999999999999"
			case "region":
				c.request.Region = "foreign-region"
			case "service":
				c.request.Service = pricing.ComputeCatalogService
			case "expired":
				c.validUntil = now
			case "future":
				c.observedAt = now.Add(time.Second)
			case "old inner catalog":
				c.catalog = old.catalog
			case "missing zero rate":
				v = pricing.RegionalStandardStorageUsage{Seconds: seconds}
				c.catalog = pricing.Catalog{}
			case "month":
				m = m.AddDate(0, 1, 0)
			}
			if fault != "missing bucket" {
				u[id] = v
			}
			cs[r] = c
			if fault == "missing catalog" {
				delete(cs, r)
			}
			if fault == "extra catalog" {
				foreign := r
				foreign.Region = "foreign-region"
				cs[foreign] = c
			}
			if result, e := priceDiskGrowthStorage(source, u, cs, m, now); e == nil || result.JSON() != nil {
				t.Fatal("invalid subtotal accepted")
			}
		})
	}
	for id := range usage {
		usage[id] = pricing.RegionalStandardStorageUsage{Seconds: seconds}
	}
	zero, err := priceDiskGrowthStorage(source, usage, catalogs, month, now)
	if err != nil || zero.micros != 0 || len(zero.costs) != len(profiles) {
		t.Fatal("explicit zero forecasts failed", err)
	}
	for _, c := range zero.costs {
		if len(c.quotes) != 3 {
			t.Fatal("zero skipped rates")
		}
	}
	key := basis.requests[0]
	short := catalogs[key]
	short.validUntil = now.Add(time.Second)
	catalogs[key] = short
	clipped, err := priceDiskGrowthStorage(source, usage, catalogs, month, now)
	if err != nil || clipped.validUntil != short.validUntil {
		t.Fatal("widened deadline", err)
	}
}
