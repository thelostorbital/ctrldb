// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/pricing"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func fourBucketForecast(t *testing.T, plan provision.Plan, at time.Time, operations int64) provision.StorageForecast {
	t.Helper()
	review, err := plan.Review(at)
	if err != nil {
		t.Fatal(err)
	}
	var buckets []map[string]any
	for _, id := range []string{"audit", "control", "backup", "dr-backup"} {
		buckets = append(buckets, map[string]any{"resourceId": id, "liveBytes": 1 << 30, "noncurrentBytes": 0, "softDeletedBytes": 0, "classAOperations": operations, "classBOperations": 0})
	}
	raw, err := json.Marshal(map[string]any{"schema": "StorageForecastV1", "planSha256": review.DocumentSHA256, "seconds": 3600, "buckets": buckets})
	if err != nil {
		t.Fatal(err)
	}
	forecast, err := provision.ParseStorageForecast(raw, plan, at)
	if err != nil {
		t.Fatal(err)
	}
	return forecast
}
func storageForecastCatalogs(t *testing.T, plan provision.Plan, home PricingCatalog, at time.Time) map[string]PricingCatalog {
	t.Helper()
	profiles, err := plan.StorageProfiles(at)
	if err != nil {
		t.Fatal(err)
	}
	catalogs := map[string]PricingCatalog{}
	for _, profile := range profiles {
		if _, ok := catalogs[profile.Location]; ok {
			continue
		}
		var skus []map[string]any
		for _, product := range []pricing.RegionalStorageProduct{pricing.RegionalStandardCapacity, pricing.RegionalStandardClassA, pricing.RegionalStandardClassB} {
			quote, err := home.SelectRegionalStandardStorage(product, at)
			if err != nil {
				t.Fatal(err)
			}
			var sku map[string]any
			if err := json.Unmarshal(quote.quote.JSON(), &sku); err != nil {
				t.Fatal(err)
			}
			sku["serviceRegions"] = []string{profile.Location}
			sku["geoTaxonomy"] = map[string]any{"type": "REGIONAL", "regions": []string{profile.Location}}
			skus = append(skus, sku)
		}
		raw, err := json.Marshal(map[string]any{"skus": skus})
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := pricing.ParseCatalog(pricing.StorageCatalogService, []pricing.CatalogPage{{ObservedAt: at, Response: raw}})
		if err != nil {
			t.Fatal(err)
		}
		catalog := home
		catalog.catalog = parsed
		catalog.request.Region = profile.Location
		catalogs[profile.Location] = catalog
	}
	return catalogs
}
func TestStorageForecastCostAllBucketsBoundAndImmutable(t *testing.T) {
	plan, home, at := plannedStorageFixture(t)
	forecast := fourBucketForecast(t, plan, at, 1)
	catalogs := storageForecastCatalogs(t, plan, home, at)
	value, err := priceStorageForecast(plan, forecast, 3600, catalogs, at)
	if err != nil {
		t.Fatal(err)
	}
	// Each fictional bucket: $1 operation + ceil($1/GiB-month / 720 hours).
	if amount, err := value.Micros(plan, forecast, 3600, at); err != nil || amount != 4*1001389 {
		t.Fatal(amount, err)
	}
	changed := fourBucketForecast(t, plan, at, 2)
	for _, check := range []bool{value.FreshFor(plan, changed, 3600, at), value.FreshFor(plan, forecast, 60, at), value.FreshFor(plan, forecast, 3600, home.validUntil), value.FreshFor(plan, forecast, 3600, at.Add(-time.Nanosecond)), value.FreshFor(provision.Plan{}, forecast, 3600, at)} {
		if check {
			t.Fatal("foreign assumptions or stale quote accepted")
		}
	}
	raw := value.JSON()
	raw[0] = 0
	var receipt struct {
		Complete bool              `json:"completeDeploymentEstimate"`
		Forecast json.RawMessage   `json:"forecast"`
		Buckets  []json.RawMessage `json:"buckets"`
	}
	if err := json.Unmarshal(value.JSON(), &receipt); err != nil || receipt.Complete || len(receipt.Buckets) != 4 || !bytes.Equal(receipt.Forecast, forecast.JSON()) {
		t.Fatal("receipt lost binding", err)
	}
}
func TestStorageForecastCostMissingForeignStaleAndOverflow(t *testing.T) {
	plan, home, at := plannedStorageFixture(t)
	forecast := fourBucketForecast(t, plan, at, 1)
	profiles, err := plan.StorageProfiles(at)
	if err != nil {
		t.Fatal(err)
	}
	dr := profiles[3].Location
	for _, mutate := range []func(map[string]PricingCatalog){
		func(c map[string]PricingCatalog) { delete(c, dr) },
		func(c map[string]PricingCatalog) { c[dr] = home },
		func(c map[string]PricingCatalog) { v := c[dr]; v.validUntil = at; c[dr] = v },
		func(c map[string]PricingCatalog) {
			v := c[dr]
			v.request.Account = "foreign@example.invalid"
			c[dr] = v
		},
	} {
		catalogs := storageForecastCatalogs(t, plan, home, at)
		mutate(catalogs)
		if value, err := priceStorageForecast(plan, forecast, 3600, catalogs, at); err == nil || value.JSON() != nil {
			t.Fatal("partial/foreign cost escaped")
		}
	}
	catalogs := storageForecastCatalogs(t, plan, home, at)
	overflowing := fourBucketForecast(t, plan, at, math.MaxInt64/1000000/3)
	if value, err := priceStorageForecast(plan, overflowing, 3600, catalogs, at); err == nil || value.JSON() != nil {
		t.Fatal("overflowing combined sum escaped")
	}
	if _, err := (StorageForecastCost{}).Micros(plan, forecast, 3600, at); err == nil {
		t.Fatal("zero evidence accepted")
	}
	early := catalogs[dr]
	early.validUntil = at.Add(time.Second)
	catalogs[dr] = early
	value, err := priceStorageForecast(plan, forecast, 3600, catalogs, at)
	if err != nil || !value.validUntil.Equal(early.validUntil) || value.FreshFor(plan, forecast, 3600, early.validUntil) {
		t.Fatal("earlier expiry extended", err)
	}
}
func TestStorageForecastCostObserverRejectsBeforeRead(t *testing.T) {
	if _, err := (*ReadClient)(nil).ObserveStorageForecastCost(context.Background(), provision.Plan{}, provision.StorageForecast{}, 3600); err == nil {
		t.Fatal("nil client accepted")
	}
	client, _, _ := pricingBridgeFixture(t, "exit 91\n")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, c := range []context.Context{nil, ctx, context.Background()} {
		value, err := client.ObserveStorageForecastCost(c, provision.Plan{}, provision.StorageForecast{}, 3600)
		if err == nil || value.JSON() != nil {
			t.Fatal("invalid forecast accepted")
		}
	}
}

func TestStorageForecastCostBindsBackupGrowthWithoutExtendingEvidence(t *testing.T) {
	plan, home, at := plannedStorageFixture(t)
	forecast := fourBucketForecast(t, plan, at, 4)
	value, err := priceStorageForecast(plan, forecast, 3600, storageForecastCatalogs(t, plan, home, at), at)
	if err != nil {
		t.Fatal(err)
	}
	review, err := plan.Review(at)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{"schema": "BackupGrowthForecastV1", "planSha256": review.DocumentSHA256, "seconds": 3600, "startingHomeBytes": 10, "startingDRBytes": 20, "baseBackupCount": 2, "bytesPerBaseBackup": 15, "pitrBytes": 7, "otherNewBytes": 3})
	if err != nil {
		t.Fatal(err)
	}
	growth, err := provision.ParseBackupGrowthForecast(raw, plan, at)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := value.WithBackupGrowth(plan, forecast, growth, 3600, 40, at)
	if err != nil || !bound.FreshForBackupGrowth(plan, forecast, growth, 3600, 40, at) {
		t.Fatal(err)
	}
	if bound.subtotal != value.subtotal || !bound.validUntil.Equal(value.validUntil) || value.growth != nil {
		t.Fatal("changed cost/expiry or aliased original")
	}
	var wire struct {
		Growth json.RawMessage `json:"backupGrowthForecast"`
	}
	if json.Unmarshal(bound.JSON(), &wire) != nil || !bytes.Equal(wire.Growth, growth.JSON()) {
		t.Fatal("lost growth assumptions")
	}
	if bound.FreshForBackupGrowth(plan, forecast, growth, 3600, 41, at) || bound.FreshForBackupGrowth(plan, forecast, growth, 3600, 40, value.validUntil) {
		t.Fatal("unbound copy quantity/deadline")
	}
	for _, n := range []int64{-1, 39} {
		if got, err := value.WithBackupGrowth(plan, forecast, growth, 3600, n, at); err == nil || got.JSON() != nil {
			t.Fatal("partial coverage")
		}
	}
	if got, err := bound.WithBackupGrowth(plan, forecast, growth, 3600, 40, at); err == nil || got.JSON() != nil {
		t.Fatal("growth replaced after binding")
	}
	if got, err := value.WithBackupGrowth(plan, forecast, growth, 3600, 40, value.validUntil); err == nil || got.JSON() != nil {
		t.Fatal("stale quote annotated")
	}
}
