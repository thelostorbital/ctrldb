// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"math"
	"testing"
	"time"
)

func TestDiskGrowthArchiveCostBindsAllBilledStatesAndRates(t *testing.T) {
	dir, approval, now := growthSourceFixture(t)
	now = now.AddDate(0, 1, 0)
	source, err := readDiskGrowthSource(dir, approval.Scope().OperationID, now)
	if err != nil {
		t.Fatal(err)
	}
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	seconds := int64(month.AddDate(0, 1, 0).Sub(month) / time.Second)
	u := pricing.RegionalArchiveUsage{Seconds: seconds, LiveBytes: 1 << 30, NoncurrentBytes: 2 << 30, SoftDeletedBytes: 3 << 30, ClassAOperations: 3, ClassBOperations: 4, RetrievalBytes: 2 << 30, EarlyDeletedBytes: 1 << 30, EarlyDeleteRemainingSeconds: 86400}
	basis, err := growthArchiveInputs(source, u, month, now)
	if err != nil {
		t.Fatal(err)
	}
	_, old, at := archiveCostFixture(t)
	var skus []json.RawMessage
	for _, p := range []pricing.RegionalArchiveProduct{pricing.RegionalArchiveCapacity, pricing.RegionalArchiveClassA, pricing.RegionalArchiveClassB, pricing.RegionalArchiveRetrieval, pricing.RegionalArchiveEarlyDelete} {
		q, e := old.catalog.SelectRegionalArchiveStorage(p, basis.profile.Location, at)
		if e != nil {
			t.Fatal(e)
		}
		skus = append(skus, q.JSON())
	}
	raw, err := json.Marshal(map[string]any{"skus": skus})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := pricing.ParseCatalog(pricing.StorageCatalogService, []pricing.CatalogPage{{ObservedAt: now, Response: raw}})
	if err != nil {
		t.Fatal(err)
	}
	c := PricingCatalog{request: basis.request, projectNumber: source.number, catalog: parsed, observedAt: now, validUntil: now.Add(time.Minute)}
	got, err := priceDiskGrowthArchive(source, u, c, month, now)
	if err != nil {
		t.Fatal(err)
	}
	want := int64(10000000) + (6*1000000*seconds+2592000-1)/2592000
	if got.micros != want || got.usage != u || len(got.quotes) != 5 || got.validUntil != c.validUntil {
		t.Fatal("incorrect archive subtotal", got.micros, want)
	}
	var receipt struct {
		SourceSHA256               string
		Profile                    provision.BucketStorageProfile
		Usage                      pricing.RegionalArchiveUsage
		Components                 []json.RawMessage
		CompleteDeploymentEstimate bool
	}
	if json.Unmarshal(got.JSON(), &receipt) != nil || receipt.SourceSHA256 != basis.sourceSHA || receipt.Profile != basis.profile || receipt.Usage != u || len(receipt.Components) != 5 || receipt.CompleteDeploymentEstimate {
		t.Fatal("lost receipt binding")
	}
	raw = got.JSON()
	raw[0] = 0
	if !json.Valid(got.JSON()) {
		t.Fatal("receipt alias")
	}
	for _, fault := range []string{"account", "project", "number", "region", "service", "expired", "future", "old inner", "missing zero rate", "negative", "duration", "early duration", "overflow", "month", "nil source"} {
		t.Run(fault, func(t *testing.T) {
			cat := c
			usage := u
			m := month
			s := source
			switch fault {
			case "account":
				cat.request.Account = "foreign@example.invalid"
			case "project":
				cat.request.Project = "foreign-project"
			case "number":
				cat.projectNumber = "999999999999"
			case "region":
				cat.request.Region = "us-east1"
			case "service":
				cat.request.Service = pricing.ComputeCatalogService
			case "expired":
				cat.validUntil = now
			case "future":
				cat.observedAt = now.Add(time.Second)
			case "old inner":
				cat.catalog = old.catalog
			case "missing zero rate":
				cat.catalog = pricing.Catalog{}
				usage = pricing.RegionalArchiveUsage{Seconds: seconds}
			case "negative":
				usage.SoftDeletedBytes = -1
			case "duration":
				usage.Seconds--
			case "early duration":
				usage.EarlyDeleteRemainingSeconds = pricing.ArchiveMinimumDurationSeconds + 1
			case "overflow":
				usage.ClassAOperations = math.MaxInt64
			case "month":
				m = m.AddDate(0, 1, 0)
			case "nil source":
				s = nil
			}
			if result, e := priceDiskGrowthArchive(s, usage, cat, m, now); e == nil || result.JSON() != nil {
				t.Fatal("invalid archive accepted")
			}
		})
	}
	zero := pricing.RegionalArchiveUsage{Seconds: seconds}
	idle, err := priceDiskGrowthArchive(source, zero, c, month, now)
	if err != nil || idle.micros != 0 || len(idle.quotes) != 5 {
		t.Fatal("zero skipped rates", err)
	}
	missingRaw, err := json.Marshal(map[string]any{"skus": skus[:4]})
	if err != nil {
		t.Fatal(err)
	}
	partial, err := pricing.ParseCatalog(pricing.StorageCatalogService, []pricing.CatalogPage{{ObservedAt: now, Response: missingRaw}})
	if err != nil {
		t.Fatal(err)
	}
	missing := c
	missing.catalog = partial
	if result, e := priceDiskGrowthArchive(source, zero, missing, month, now); e == nil || result.JSON() != nil {
		t.Fatal("missing early-delete rate accepted")
	}
	c.validUntil = now.Add(time.Second)
	clipped, err := priceDiskGrowthArchive(source, u, c, month, now)
	if err != nil || clipped.validUntil != c.validUntil {
		t.Fatal("expiry widened", err)
	}
}
