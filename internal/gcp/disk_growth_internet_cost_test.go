// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"math"
	"testing"
	"time"
)

func TestDiskGrowthInternetCostRequiresAllDestinationsAndTotalBytes(t *testing.T) {
	dir, approval, now := growthSourceFixture(t)
	now = now.AddDate(0, 1, 0)
	source, err := readDiskGrowthSource(dir, approval.Scope().OperationID, now)
	if err != nil {
		t.Fatal(err)
	}
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	basis, err := growthInternetInputs(source, 1<<30, month, now)
	if err != nil {
		t.Fatal(err)
	}
	_, old := internetCostFixture(t)
	selected, err := old.catalog.SelectPremiumInternetDestinations(basis.region, fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	var skus []json.RawMessage
	for _, q := range selected {
		skus = append(skus, q.JSON())
	}
	raw, err := json.Marshal(map[string]any{"skus": skus})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := pricing.ParseCatalog(pricing.ComputeCatalogService, []pricing.CatalogPage{{ObservedAt: now, Response: raw}})
	if err != nil {
		t.Fatal(err)
	}
	c := PricingCatalog{request: basis.request, projectNumber: source.number, catalog: parsed, observedAt: now, validUntil: now.Add(time.Minute)}
	got, err := priceDiskGrowthInternet(source, 1<<30, c, month, now)
	if err != nil {
		t.Fatal(err)
	}
	if got.micros != 230000 || got.outboundBytes != 1<<30 || got.validUntil != c.validUntil {
		t.Fatal("bytes multiplied by duration or deadline widened")
	}
	var receipt struct {
		SourceSHA256, SourceRegion string
		OutboundBytes              int64
		CompleteDeploymentEstimate bool
		Candidates                 []json.RawMessage
	}
	if json.Unmarshal(got.JSON(), &receipt) != nil || receipt.SourceSHA256 != basis.sourceSHA || receipt.SourceRegion != basis.region || receipt.OutboundBytes != 1<<30 || receipt.CompleteDeploymentEstimate || len(receipt.Candidates) != 14 {
		t.Fatal("lost source or destination evidence")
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
				changed.request.Service = pricing.StorageCatalogService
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
			if result, e := priceDiskGrowthInternet(s, n, changed, m, now); e == nil || result.JSON() != nil {
				t.Fatal("invalid internet cost accepted")
			}
		})
	}
	zero, err := priceDiskGrowthInternet(source, 0, c, month, now)
	if err != nil || zero.micros != 0 || len(zero.quotes) != 14 {
		t.Fatal("zero skipped rate", err)
	}
	// A single byte rounds upward independently of calendar-month duration.
	tiny, err := priceDiskGrowthInternet(source, 1, c, month, now)
	if err != nil || tiny.micros != 1 {
		t.Fatal("rounded down", err)
	}
	large, err := priceDiskGrowthInternet(source, math.MaxInt64, c, month, now)
	if err != nil || large.micros <= 0 {
		t.Fatal("large byte count overflowed", err)
	}
	incompleteRaw, err := json.Marshal(map[string]any{"skus": skus[:len(skus)-1]})
	if err != nil {
		t.Fatal(err)
	}
	incomplete, err := pricing.ParseCatalog(pricing.ComputeCatalogService, []pricing.CatalogPage{{ObservedAt: now, Response: incompleteRaw}})
	if err != nil {
		t.Fatal(err)
	}
	missing := c
	missing.catalog = incomplete
	if result, e := priceDiskGrowthInternet(source, 0, missing, month, now); e == nil || result.JSON() != nil {
		t.Fatal("missing destination accepted at zero bytes")
	}
	c.validUntil = now.Add(time.Second)
	short, err := priceDiskGrowthInternet(source, 0, c, month, now)
	if err != nil || short.validUntil != c.validUntil {
		t.Fatal("deadline widened", err)
	}
	if _, err := (*ReadClient)(nil).readDiskGrowthInternetCost(context.Background(), source, 0, month); err == nil {
		t.Fatal("nil reader accepted")
	}
}
