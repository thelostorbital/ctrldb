// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"testing"
	"time"
)

func growthMonthlyCatalogFixture(t *testing.T, source *diskGrowthSource, u growthMonthlyWorkload, month, now time.Time, pages ...map[string]json.RawMessage) (diskGrowthPricingShape, map[PricingCatalogRequest]PricingCatalog) {
	t.Helper()
	_, parts, _, _ := deploymentCostPartsFixture(t)
	// Merge synthetic catalogs with unique fictional SKU identities. Duplicate
	// copies of the same tariff from different component fixtures are coalesced.
	skus := map[string][]json.RawMessage{}
	seen := map[string]bool{}
	for _, q := range parts.quotes() {
		var row map[string]any
		if json.Unmarshal(q.quote.JSON(), &row) != nil {
			t.Fatal("fixture SKU")
		}
		originalID := row["skuId"]
		category := row["category"].(map[string]any)
		delete(row, "name")
		delete(row, "skuId")
		identity, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		key := q.catalog.request.Service + string(identity)
		if seen[key] {
			continue
		}
		seen[key] = true
		service := q.catalog.request.Service
		id := fmt.Sprintf("%04X-AAAA-BBBB", len(skus[service])+1)
		if service == pricing.NetworkingCatalogService && category["resourceGroup"] == "Nat" {
			id = originalID.(string) // NAT selectors deliberately pin published SKU identities.
		}
		row["skuId"] = id
		row["name"] = service + "/skus/" + id
		raw, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		skus[service] = append(skus[service], raw)
	}
	basis, err := growthMonthlyInputs(source, u, month, now)
	if err != nil {
		t.Fatal(err)
	}
	catalogs := map[PricingCatalogRequest]PricingCatalog{}
	for _, r := range basis.requests {
		raw, err := json.Marshal(map[string]any{"skus": skus[r.Service]})
		if err != nil {
			t.Fatal(err)
		}
		if len(pages) > 0 {
			pages[0][r.Service] = bytes.Clone(raw)
		}
		parsed, err := pricing.ParseCatalog(r.Service, []pricing.CatalogPage{{ObservedAt: now, Response: raw}})
		if err != nil {
			t.Fatal(err)
		}
		catalogs[r] = PricingCatalog{request: r, projectNumber: source.number, catalog: parsed, observedAt: now, validUntil: now.Add(time.Minute)}
	}
	var plan struct{ PricingShape observation.MachineType }
	if json.Unmarshal(source.plan.JSON(), &plan) != nil {
		t.Fatal("shape")
	}
	files, err := json.Marshal(source.files)
	if err != nil {
		t.Fatal(err)
	}
	return diskGrowthPricingShape{backupHash(files), plan.PricingShape, now, now.Add(time.Minute)}, catalogs
}
func TestDiskGrowthMonthlyCostRequiresEveryGroupAndCommonObservation(t *testing.T) {
	source, u, month, now := growthMonthlyWorkloadFixture(t)
	shape, catalogs := growthMonthlyCatalogFixture(t, source, u, month, now)
	old, next := source.data.SizeGiB, source.data.SizeGiB+25

	basisCheck, e := growthMonthlyInputs(source, u, month, now)
	if e != nil {
		t.Fatal("inputs", e)
	}
	subsetCheck := func(rs []PricingCatalogRequest) map[PricingCatalogRequest]PricingCatalog {
		m := map[PricingCatalogRequest]PricingCatalog{}
		for _, r := range rs {
			m[r] = catalogs[r]
		}
		return m
	}
	if _, e := priceDiskGrowthRestore(source, shape, catalogs[basisCheck.compute], old, next, u.Restore, month, now); e != nil {
		t.Fatal("fixture restore", e)
	}
	if _, e := priceDiskGrowthStorage(source, u.Storage, subsetCheck(basisCheck.storage), month, now); e != nil {
		t.Fatal("fixture storage", e)
	}
	if _, e := priceDiskGrowthNetwork(source, u.Network, subsetCheck(basisCheck.network), month, now); e != nil {
		t.Fatal("fixture network", e)
	}
	serviceCheck := map[string]PricingCatalog{}
	for service, r := range basisCheck.services {
		serviceCheck[service] = catalogs[r]
	}
	if _, e := priceDiskGrowthServices(source, u.Services, serviceCheck, month, now); e != nil {
		t.Fatal("fixture services", e)
	}
	if _, e := priceDiskGrowthCopy(source, u.CopyBytes, catalogs[basisCheck.copy], month, now); e != nil {
		t.Fatal("fixture copy", e)
	}
	if _, e := priceDiskGrowthInternet(source, u.InternetBytes, catalogs[basisCheck.compute], month, now); e != nil {
		t.Fatal("fixture internet", e)
	}
	if _, e := priceDiskGrowthArchive(source, u.Archive, catalogs[basisCheck.archive], month, now); e != nil {
		t.Fatal("fixture archive", e)
	}
	if _, e := priceDiskGrowthTransfer(source, u.Transfer, catalogs[basisCheck.compute], month, now); e != nil {
		t.Fatal("fixture transfer", e)
	}
	got, err := priceDiskGrowthMonthly(source, shape, u, catalogs, old, next, month, now)
	if err != nil {
		t.Fatal(err)
	}
	var receipt struct {
		SourceSHA256 string
		Workload     json.RawMessage
		Components   []struct {
			Name    string
			Micros  int64
			Receipt json.RawMessage
		}
		Increment                json.RawMessage
		CompleteWorkloadCoverage bool
	}
	if json.Unmarshal(got.JSON(), &receipt) != nil || receipt.SourceSHA256 != shape.SourceSHA256 || receipt.CompleteWorkloadCoverage || len(receipt.Components) != 11 || len(receipt.Workload) == 0 || len(receipt.Increment) == 0 {
		t.Fatal("lost scope or group")
	}
	var sum int64
	names := map[string]bool{}
	for _, p := range receipt.Components {
		if names[p.Name] || p.Micros < 0 || !json.Valid(p.Receipt) {
			t.Fatal("duplicate/invalid group")
		}
		names[p.Name] = true
		sum += p.Micros
	}
	seconds := int64(month.AddDate(0, 1, 0).Sub(month) / time.Second)
	expectedIncrement := (25*100000*seconds + 2592000 - 1) / 2592000
	if got.baselineMicros != sum || got.incrementMicros != expectedIncrement || got.totalMicros != sum+expectedIncrement || got.validUntil != now.Add(time.Minute) {
		t.Fatal("sum/increment/expiry mismatch")
	}
	var restore struct{ Base json.RawMessage }
	if json.Unmarshal(receipt.Components[4].Receipt, &restore) != nil || !bytes.Equal(restore.Base, receipt.Components[0].Receipt) {
		t.Fatal("restore uses different primary estimate")
	}
	raw := got.JSON()
	raw[0] = 0
	if !json.Valid(got.JSON()) {
		t.Fatal("receipt alias")
	}
	for key := range catalogs {
		t.Run("missing "+key.Service+" "+key.Region, func(t *testing.T) {
			copy := map[PricingCatalogRequest]PricingCatalog{}
			for k, v := range catalogs {
				if k != key {
					copy[k] = v
				}
			}
			if result, e := priceDiskGrowthMonthly(source, shape, u, copy, old, next, month, now); e == nil || result.JSON() != nil {
				t.Fatal("partial catalog set accepted")
			}
		})
	}
	basis, err := growthMonthlyInputs(source, u, month, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"extra", "number", "account", "expired", "future", "missing rates", "workload", "shape", "month", "same size"} {
		t.Run(fault, func(t *testing.T) {
			copy := map[PricingCatalogRequest]PricingCatalog{}
			for k, v := range catalogs {
				copy[k] = v
			}
			r := basis.compute
			c := copy[r]
			usage := u
			sh := shape
			m := month
			n := next
			switch fault {
			case "number":
				c.projectNumber = "999999999999"
			case "account":
				c.request.Account = "foreign@example.invalid"
			case "expired":
				c.validUntil = now
			case "future":
				c.observedAt = now.Add(time.Second)
			case "missing rates":
				c.catalog = pricing.Catalog{}
			case "workload":
				usage.CopyBytes--
			case "shape":
				sh.SourceSHA256 = ""
			case "month":
				m = m.AddDate(0, 1, 0)
			case "same size":
				n = old
			}
			copy[r] = c
			if fault == "extra" {
				r.Region = "us-west1"
				copy[r] = c
			}
			if result, e := priceDiskGrowthMonthly(source, sh, usage, copy, old, n, m, now); e == nil || result.JSON() != nil {
				t.Fatal("inconsistent monthly estimate accepted")
			}
		})
	}
	r := basis.services[pricing.MonitoringCatalogService]
	c := catalogs[r]
	c.validUntil = now.Add(time.Second)
	catalogs[r] = c
	short, err := priceDiskGrowthMonthly(source, shape, u, catalogs, old, next, month, now)
	if err != nil || short.validUntil != c.validUntil {
		t.Fatal("component deadline widened", err)
	}
}
