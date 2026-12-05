// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"math"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/pricing"
)

func TestDiskGrowthNetworkCostBindsMonthlyForecastAndAllRates(t *testing.T) {
	dir, approval, now := growthSourceFixture(t)
	now = now.AddDate(0, 1, 0)
	source, err := readDiskGrowthSource(dir, approval.Scope().OperationID, now)
	if err != nil {
		t.Fatal(err)
	}
	_, logCatalogs, old := networkLogCostFixture(t)
	nat, natAt := natCostCatalog(t, nil)
	rawSKUs := map[string][]json.RawMessage{}
	for _, p := range []pricing.NetworkLogProduct{pricing.NetworkLogGeneration, pricing.NetworkLogStorage, pricing.NetworkLogRetention} {
		c := logCatalogs[p.Service()]
		q, e := c.catalog.SelectNetworkLog(p, c.request.Region, old)
		if e != nil {
			t.Fatal(e)
		}
		rawSKUs[p.Service()] = append(rawSKUs[p.Service()], q.JSON())
	}
	for _, p := range []pricing.PublicNATProduct{pricing.PublicNATGateway, pricing.PublicNATIP, pricing.PublicNATData} {
		q, e := nat.SelectPublicNAT(p, natAt)
		if e != nil {
			t.Fatal(e)
		}
		rawSKUs[pricing.NetworkingCatalogService] = append(rawSKUs[pricing.NetworkingCatalogService], q.quote.JSON())
	}
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	seconds := int64(month.AddDate(0, 1, 0).Sub(month) / time.Second)
	u := growthNetworkUsage{pricing.NetworkLogUsage{Seconds: seconds, GeneratedBytes: 1 << 30, StoredBytes: 2 << 30, AdditionalRetentionBytes: 3 << 30}, pricing.PublicNATUsage{Seconds: seconds, AssignedVMs: 2, ExternalIPs: 3, InboundBytes: 1 << 30, OutboundBytes: 2 << 30}}
	basis, err := growthNetworkInputs(source, u, month, now)
	if err != nil {
		t.Fatal(err)
	}
	catalogs := map[PricingCatalogRequest]PricingCatalog{}
	for _, request := range basis.requests {
		raw, e := json.Marshal(map[string]any{"skus": rawSKUs[request.Service]})
		if e != nil {
			t.Fatal(e)
		}
		parsed, e := pricing.ParseCatalog(request.Service, []pricing.CatalogPage{{ObservedAt: now, Response: raw}})
		if e != nil {
			t.Fatal(e)
		}
		catalogs[request] = PricingCatalog{catalog: parsed, request: request, projectNumber: source.number, observedAt: now, validUntil: now.Add(time.Minute)}
	}
	got, err := priceDiskGrowthNetwork(source, u, catalogs, month, now)
	if err != nil {
		t.Fatal(err)
	}
	// Fixture rates are $1/GiB for generation/storage/data, $1 per 720-hour
	// GiB-month for retention, and $1 per VM/IP hour for NAT.
	wantLogs := int64(3000000) + (3*1000000*seconds+2592000-1)/2592000
	wantNAT := int64(5*1000000*seconds/3600 + 3000000)
	if got.logMicros != wantLogs || got.natMicros != wantNAT || len(got.logQuotes) != 3 || len(got.nat.quotes) != 3 || got.validUntil != now.Add(time.Minute) {
		t.Fatal("incorrect component totals", got.logMicros, got.natMicros)
	}
	var receipt struct {
		Usage                      growthNetworkUsage
		CompleteDeploymentEstimate bool
		SourceSHA256               string
		LogComponents              []json.RawMessage
		NAT                        json.RawMessage
	}
	if json.Unmarshal(got.JSON(), &receipt) != nil || receipt.Usage != u || receipt.CompleteDeploymentEstimate || receipt.SourceSHA256 != basis.sourceSHA || len(receipt.LogComponents) != 3 || len(receipt.NAT) == 0 {
		t.Fatal("lost forecast bindings")
	}
	raw := got.JSON()
	raw[0] = 0
	if !json.Valid(got.JSON()) {
		t.Fatal("receipt alias")
	}
	for _, fault := range []string{"missing", "extra", "account", "project", "number", "region", "service", "expired", "future", "negative logs", "negative NAT", "no VMs", "no IPs", "too many VMs", "interval", "month", "overflow", "missing zero rate"} {
		t.Run(fault, func(t *testing.T) {
			copied := map[PricingCatalogRequest]PricingCatalog{}
			for k, v := range catalogs {
				copied[k] = v
			}
			key := basis.requests[0]
			c := copied[key]
			usage, m := u, month
			switch fault {
			case "account":
				c.request.Account = "foreign@example.invalid"
			case "project":
				c.request.Project = "other-project"
			case "number":
				c.projectNumber = "999999999999"
			case "region":
				c.request.Region = "us-east1"
			case "service":
				c.request.Service = pricing.ComputeCatalogService
			case "expired":
				c.validUntil = now
			case "future":
				c.observedAt = now.Add(time.Second)
			case "negative logs":
				usage.Logs.StoredBytes = -1
			case "negative NAT":
				usage.NAT.OutboundBytes = -1
			case "no VMs":
				usage.NAT.AssignedVMs = 0
			case "no IPs":
				usage.NAT.ExternalIPs = 0
			case "too many VMs":
				usage.NAT.AssignedVMs = 33
			case "interval":
				usage.Logs.Seconds--
			case "month":
				m = m.AddDate(0, 1, 0)
			case "overflow":
				usage.NAT.ExternalIPs = math.MaxInt64
			case "missing zero rate":
				usage.Logs.GeneratedBytes = 0
				c.catalog = pricing.Catalog{}
			}
			copied[key] = c
			if fault == "missing" {
				delete(copied, key)
			}
			if fault == "extra" {
				foreign := key
				foreign.Region = "us-east1"
				copied[foreign] = c
			}
			if result, e := priceDiskGrowthNetwork(source, usage, copied, m, now); e == nil || result.JSON() != nil {
				t.Fatal("invalid forecast accepted")
			}
		})
	}
	u.Logs.GeneratedBytes, u.Logs.StoredBytes, u.Logs.AdditionalRetentionBytes = 0, 0, 0
	u.NAT.InboundBytes, u.NAT.OutboundBytes = 0, 0
	idle, err := priceDiskGrowthNetwork(source, u, catalogs, month, now)
	if err != nil || idle.logMicros != 0 || idle.natMicros != 5*1000000*seconds/3600 || len(idle.logQuotes) != 3 || len(idle.nat.quotes) != 3 {
		t.Fatal("idle allocation charges or zero usage rates lost", err)
	}
	key := basis.requests[0]
	short := catalogs[key]
	short.validUntil = now.Add(time.Second)
	catalogs[key] = short
	got, err = priceDiskGrowthNetwork(source, u, catalogs, month, now)
	if err != nil || got.validUntil != short.validUntil {
		t.Fatal("widened expiry", err)
	}
}
