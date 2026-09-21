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

func plannedStorageFixture(t *testing.T) (provision.Plan, PricingCatalog, time.Time) {
	t.Helper()
	plan, _, compute := plannedCostFixture(t)
	c, old := storageCostCatalog(t, nil)
	var skus []json.RawMessage
	for _, p := range []pricing.RegionalStorageProduct{pricing.RegionalStandardCapacity, pricing.RegionalStandardClassA, pricing.RegionalStandardClassB} {
		q, err := c.SelectRegionalStandardStorage(p, old)
		if err != nil {
			t.Fatal(err)
		}
		skus = append(skus, q.quote.JSON())
	}
	raw, err := json.Marshal(map[string]any{"skus": skus})
	if err != nil {
		t.Fatal(err)
	}
	at := fixedClock()
	parsed, err := pricing.ParseCatalog(pricing.StorageCatalogService, []pricing.CatalogPage{{ObservedAt: at, Response: raw}})
	if err != nil {
		t.Fatal(err)
	}
	c.catalog = parsed
	c.request = compute.request
	c.request.Service = pricing.StorageCatalogService
	c.observedAt = at
	c.validUntil = at.Add(time.Minute)
	return plan, c, at
}
func TestPlannedStorageBindsBucketUsageAndExpiry(t *testing.T) {
	plan, catalog, at := plannedStorageFixture(t)
	u := pricing.RegionalStandardStorageUsage{Seconds: 3600, LiveBytes: 1 << 30, NoncurrentBytes: 2 << 30, SoftDeletedBytes: 3 << 30, ClassAOperations: 1, ClassBOperations: 2}
	value, err := catalog.PricePlannedStorage(plan, "backup", u, at)
	if err != nil {
		t.Fatal(err)
	}
	if !value.FreshFor(plan, "backup", u, at) || value.FreshFor(plan, "control", u, at) || value.FreshFor(plan, "backup", u, catalog.validUntil) || value.FreshFor(provision.Plan{}, "backup", u, at) {
		t.Fatal("bucket/plan/expiry not bound")
	}
	if amount, err := value.Micros(plan, "backup", u, at); err != nil || amount != 3008334 {
		t.Fatal(amount, err)
	}
	for _, mutate := range []func(*pricing.RegionalStandardStorageUsage){func(v *pricing.RegionalStandardStorageUsage) { v.Seconds++ }, func(v *pricing.RegionalStandardStorageUsage) { v.LiveBytes++ }, func(v *pricing.RegionalStandardStorageUsage) { v.NoncurrentBytes++ }, func(v *pricing.RegionalStandardStorageUsage) { v.SoftDeletedBytes++ }, func(v *pricing.RegionalStandardStorageUsage) { v.ClassAOperations++ }, func(v *pricing.RegionalStandardStorageUsage) { v.ClassBOperations++ }} {
		changed := u
		mutate(&changed)
		if value.FreshFor(plan, "backup", changed, at) {
			t.Fatal("changed assumptions accepted")
		}
		if _, err := value.Micros(plan, "backup", changed, at); err == nil {
			t.Fatal("changed amount usable")
		}
	}
	var receipt struct {
		Plan     string                         `json:"planSha256"`
		Complete bool                           `json:"completeDeploymentEstimate"`
		Profile  provision.BucketStorageProfile `json:"bucketProfile"`
	}
	if err := json.Unmarshal(value.JSON(), &receipt); err != nil {
		t.Fatal(err)
	}
	review, err := plan.Review(at)
	if err != nil {
		t.Fatal(err)
	}
	profiles, err := plan.StorageProfiles(at)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.Plan != review.DocumentSHA256 || receipt.Complete || receipt.Profile != profiles[2] {
		t.Fatal("receipt profile mismatch")
	}
	copy := value.JSON()
	copy[0] = 0
	if !json.Valid(value.JSON()) {
		t.Fatal("aliased receipt")
	}
	catalog.validUntil = review.ExpiresAt.Add(time.Minute)
	value, err = catalog.PricePlannedStorage(plan, "backup", u, at)
	if err != nil || !value.validUntil.Equal(review.ExpiresAt) {
		t.Fatal("plan lifetime extended", err)
	}
}
func TestPlannedStorageRejectsForeignScopeAndDRFallback(t *testing.T) {
	plan, catalog, at := plannedStorageFixture(t)
	u := pricing.RegionalStandardStorageUsage{Seconds: 60}
	for _, id := range []string{"", "missing", "instance", "dr-backup"} {
		if v, err := catalog.PricePlannedStorage(plan, id, u, at); err == nil || v.JSON() != nil {
			t.Fatal("unknown/nonbucket or home rate for DR accepted", id)
		}
	}
	for _, mutate := range []func(*PricingCatalog){func(c *PricingCatalog) { c.request.Account = "other@example.invalid" }, func(c *PricingCatalog) { c.request.Project = "other-project" }, func(c *PricingCatalog) { c.request.Region = "asia-south1" }, func(c *PricingCatalog) { c.request.Service = pricing.ComputeCatalogService }, func(c *PricingCatalog) { c.validUntil = at }} {
		changed := catalog
		mutate(&changed)
		if v, err := changed.PricePlannedStorage(plan, "backup", u, at); err == nil || v.JSON() != nil {
			t.Fatal("foreign/stale catalog accepted")
		}
	}
	if _, err := catalog.PricePlannedStorage(plan, "backup", pricing.RegionalStandardStorageUsage{}, at); err == nil {
		t.Fatal("invalid usage accepted")
	}
	if _, err := (PlannedStorageCost{}).Micros(plan, "backup", u, at); err == nil {
		t.Fatal("zero evidence accepted")
	}
}
func TestPlannedStorageObserverRejectsBeforeDispatch(t *testing.T) {
	u := pricing.RegionalStandardStorageUsage{Seconds: 60}
	if _, err := (*ReadClient)(nil).ObservePlannedStorageCost(context.Background(), provision.Plan{}, "backup", u); err == nil {
		t.Fatal("nil accepted")
	}
	c, _, _ := pricingBridgeFixture(t, "exit 91\n")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, v := range []context.Context{nil, ctx, context.Background()} {
		if _, err := c.ObservePlannedStorageCost(v, provision.Plan{}, "backup", u); err == nil {
			t.Fatal("missing plan or cancellation accepted")
		}
	}
}
