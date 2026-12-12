// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"testing"
	"time"
)

func TestDiskGrowthTransferCostChargesBothDirectionsAndEndpoints(t *testing.T) {
	dir, approval, now := growthSourceFixture(t)
	now = now.AddDate(0, 1, 0)
	source, err := readDiskGrowthSource(dir, approval.Scope().OperationID, now)
	if err != nil {
		t.Fatal(err)
	}
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	seconds := int64(month.AddDate(0, 1, 0).Sub(month) / time.Second)
	u := growthTransferUsage{seconds, 1 << 30, []provision.ComputeTransferRoute{{Source: "us-central1", Destination: "us-east1", Bytes: 2 << 30}, {Source: "us-east1", Destination: "us-central1", Bytes: 3 << 30}}}
	basis, err := growthTransferInputs(source, u, month, now)
	if err != nil {
		t.Fatal(err)
	}
	_, old, _, skus := computeTransferCostFixture(t)
	raw, err := json.Marshal(map[string]any{"skus": skus})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := pricing.ParseCatalog(pricing.ComputeCatalogService, []pricing.CatalogPage{{ObservedAt: now, Response: raw}})
	if err != nil {
		t.Fatal(err)
	}
	c := PricingCatalog{request: basis.request, projectNumber: source.number, catalog: parsed, observedAt: now, validUntil: now.Add(time.Minute)}
	got, err := priceDiskGrowthTransfer(source, u, c, month, now)
	if err != nil {
		t.Fatal(err)
	}
	// 0.1 interzone + 2*(0.2+0.3) home-to-peer + 3*(0.4+0.5) peer-to-home.
	if got.micros != 3800000 || len(got.quotes) != 5 || got.validUntil != c.validUntil {
		t.Fatal("endpoint omitted or bytes multiplied by duration", got.micros)
	}
	var receipt struct {
		SourceSHA256               string
		Forecast                   json.RawMessage
		CompleteDeploymentEstimate bool
		Components                 []struct {
			Charge string
			Bytes  int64
		}
	}
	if json.Unmarshal(got.JSON(), &receipt) != nil || receipt.SourceSHA256 != basis.sourceSHA || !bytes.Equal(receipt.Forecast, basis.forecast.JSON()) || receipt.CompleteDeploymentEstimate || len(receipt.Components) != 5 || receipt.Components[2].Charge != "regional-inbound" || receipt.Components[2].Bytes != 2<<30 {
		t.Fatal("lost bindings")
	}
	raw = got.JSON()
	raw[0] = 0
	if !json.Valid(got.JSON()) {
		t.Fatal("receipt alias")
	}
	for _, fault := range []string{"account", "project", "number", "region", "service", "expired", "future", "old inner", "missing zero rate", "negative", "duration", "nil routes", "duplicate", "same region", "foreign endpoints", "negative route", "invalid region", "too many", "month", "nil source"} {
		t.Run(fault, func(t *testing.T) {
			cat := c
			usage := u
			usage.Routes = append([]provision.ComputeTransferRoute{}, u.Routes...)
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
				cat.request.Service = pricing.StorageCatalogService
			case "expired":
				cat.validUntil = now
			case "future":
				cat.observedAt = now.Add(time.Second)
			case "old inner":
				cat.catalog = old.catalog
			case "missing zero rate":
				cat.catalog = pricing.Catalog{}
				usage.InterzoneBytes = 0
			case "negative":
				usage.InterzoneBytes = -1
			case "duration":
				usage.Seconds--
			case "nil routes":
				usage.Routes = nil
			case "duplicate":
				usage.Routes = append(usage.Routes, usage.Routes[0])
			case "same region":
				usage.Routes[0].Destination = usage.Routes[0].Source
			case "foreign endpoints":
				usage.Routes[0].Source = "us-west1"
			case "negative route":
				usage.Routes[0].Bytes = -1
			case "invalid region":
				usage.Routes[0].Destination = "US-EAST1"
			case "too many":
				usage.Routes = make([]provision.ComputeTransferRoute, 33)
			case "month":
				m = m.AddDate(0, 1, 0)
			case "nil source":
				s = nil
			}
			if result, e := priceDiskGrowthTransfer(s, usage, cat, m, now); e == nil || result.JSON() != nil {
				t.Fatal("invalid transfer accepted")
			}
		})
	}
	reversed := u
	reversed.Routes = []provision.ComputeTransferRoute{u.Routes[1], u.Routes[0]}
	canonical, err := priceDiskGrowthTransfer(source, reversed, c, month, now)
	if err != nil || !bytes.Equal(canonical.JSON(), got.JSON()) {
		t.Fatal("unstable route order", err)
	}
	zero := u
	zero.InterzoneBytes = 0
	zero.Routes = append([]provision.ComputeTransferRoute{}, u.Routes...)
	for i := range zero.Routes {
		zero.Routes[i].Bytes = 0
	}
	idle, err := priceDiskGrowthTransfer(source, zero, c, month, now)
	if err != nil || idle.micros != 0 || len(idle.quotes) != 5 {
		t.Fatal("zero skipped rates", err)
	}
	missingRaw, err := json.Marshal(map[string]any{"skus": skus[:4]})
	if err != nil {
		t.Fatal(err)
	}
	partial, err := pricing.ParseCatalog(pricing.ComputeCatalogService, []pricing.CatalogPage{{ObservedAt: now, Response: missingRaw}})
	if err != nil {
		t.Fatal(err)
	}
	missing := c
	missing.catalog = partial
	if result, e := priceDiskGrowthTransfer(source, zero, missing, month, now); e == nil || result.JSON() != nil {
		t.Fatal("missing zero endpoint rate accepted")
	}
	zero.Routes = []provision.ComputeTransferRoute{}
	noRoutes, err := priceDiskGrowthTransfer(source, zero, c, month, now)
	if err != nil || noRoutes.micros != 0 || len(noRoutes.quotes) != 1 {
		t.Fatal("explicit empty routes failed", err)
	}
	c.validUntil = now.Add(time.Second)
	clipped, err := priceDiskGrowthTransfer(source, u, c, month, now)
	if err != nil || clipped.validUntil != c.validUntil {
		t.Fatal("expiry widened", err)
	}
}
