// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"testing"
	"time"
)

func TestDiskGrowthCopyCostRequiresFreshRouteAndTotalBytes(t *testing.T) {
	dir, approval, now := growthSourceFixture(t)
	now = now.AddDate(0, 1, 0)
	source, err := readDiskGrowthSource(dir, approval.Scope().OperationID, now)
	if err != nil {
		t.Fatal(err)
	}
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	basis, err := growthCopyInputs(source, 1<<30, month, now)
	if err != nil {
		t.Fatal(err)
	}
	_, old, at := plannedCopyFixture(t)
	transfer, err := old.catalog.SelectRegionalStorageCopy(basis.home.Location, basis.dr.Location, at)
	if err != nil {
		t.Fatal(err)
	}
	capacity, err := old.SelectRegionalStandardStorage(pricing.RegionalStandardCapacity, at)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{"skus": []json.RawMessage{capacity.quote.JSON(), transfer.JSON()}})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := pricing.ParseCatalog(pricing.StorageCatalogService, []pricing.CatalogPage{{ObservedAt: now, Response: raw}})
	if err != nil {
		t.Fatal(err)
	}
	c := PricingCatalog{request: basis.request, projectNumber: source.number, catalog: parsed, observedAt: now, validUntil: now.Add(time.Minute)}
	got, err := priceDiskGrowthCopy(source, 1<<30, c, month, now)
	if err != nil {
		t.Fatal(err)
	}
	if got.micros != 1000000 || got.transferredBytes != 1<<30 || got.validUntil != c.validUntil {
		t.Fatal("bytes multiplied by duration or deadline widened")
	}
	var receipt struct {
		SourceSHA256               string
		Home, DR                   provision.BucketStorageProfile
		TransferredBytes           int64
		CompleteDeploymentEstimate bool
		Quote                      json.RawMessage
	}
	if json.Unmarshal(got.JSON(), &receipt) != nil || receipt.SourceSHA256 != basis.sourceSHA || receipt.Home != basis.home || receipt.DR != basis.dr || receipt.TransferredBytes != 1<<30 || receipt.CompleteDeploymentEstimate || len(receipt.Quote) == 0 {
		t.Fatal("route or source lost")
	}
	detached := got.JSON()
	detached[0] = 0
	if !json.Valid(got.JSON()) {
		t.Fatal("mutable receipt")
	}
	for _, fault := range []string{"account", "project", "number", "region", "service", "expired", "future", "stale inner", "missing zero rate", "negative", "month", "nil source"} {
		t.Run(fault, func(t *testing.T) {
			changed := c
			n := int64(0)
			m := month
			s := source
			switch fault {
			case "account":
				changed.request.Account = "foreign@example.invalid"
			case "project":
				changed.request.Project = "foreign-project"
			case "number":
				changed.projectNumber = "999999999999"
			case "region":
				changed.request.Region = "us-east1"
			case "service":
				changed.request.Service = pricing.ComputeCatalogService
			case "expired":
				changed.validUntil = now
			case "future":
				changed.observedAt = now.Add(time.Second)
			case "stale inner":
				changed.catalog = old.catalog
			case "missing zero rate":
				changed.catalog = pricing.Catalog{}
			case "negative":
				n = -1
			case "month":
				m = m.AddDate(0, 1, 0)
			case "nil source":
				s = nil
			}
			if result, e := priceDiskGrowthCopy(s, n, changed, m, now); e == nil || result.JSON() != nil {
				t.Fatal("invalid copy cost accepted")
			}
		})
	}
	zero, err := priceDiskGrowthCopy(source, 0, c, month, now)
	if err != nil || zero.micros != 0 || !zero.quote.FreshAt(now) {
		t.Fatal("zero skipped rate", err)
	}
	// A single byte rounds upward independently of calendar-month duration.
	tiny, err := priceDiskGrowthCopy(source, 1, c, month, now)
	if err != nil || tiny.micros != 1 {
		t.Fatal("rounded down", err)
	}
	c.validUntil = now.Add(time.Second)
	short, err := priceDiskGrowthCopy(source, 0, c, month, now)
	if err != nil || short.validUntil != c.validUntil {
		t.Fatal("deadline widened", err)
	}
	if _, err := (*ReadClient)(nil).readDiskGrowthCopyCost(context.Background(), source, 0, month); err == nil {
		t.Fatal("nil reader accepted")
	}
}
