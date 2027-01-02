// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func internetCostFixture(t *testing.T) (provision.Plan, PricingCatalog) {
	t.Helper()
	p, _, c := plannedCostFixture(t)
	q, err := c.catalog.SelectInfrastructure(pricing.E2Core, "us-central1", fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	var skus []any
	for i, d := range pricing.PremiumInternetDestinations() {
		var s map[string]any
		if err = json.Unmarshal(q.JSON(), &s); err != nil {
			t.Fatal(err)
		}
		id := fmt.Sprintf("AAAA-BBBB-%04d", i)
		s["name"] = pricing.ComputeCatalogService + "/skus/" + id
		s["skuId"] = id
		s["description"] = "Network Internet Data Transfer Out from Fictional Location to " + d
		s["category"] = pricing.CatalogCategory{ServiceDisplayName: "Compute Engine", ResourceFamily: "Network", ResourceGroup: "PremiumInternetEgress", UsageType: "OnDemand"}
		s["pricingInfo"].([]any)[0].(map[string]any)["pricingExpression"] = map[string]any{"usageUnit": "GiBy", "baseUnit": "By", "baseUnitConversionFactor": 1 << 30, "tieredRates": []any{map[string]any{"unitPrice": map[string]any{"currencyCode": "USD", "units": "0", "nanos": 100000000 + i*10000000}}}}
		skus = append(skus, s)
	}
	raw, err := json.Marshal(map[string]any{"skus": skus})
	if err != nil {
		t.Fatal(err)
	}
	c.catalog, err = pricing.ParseCatalog(pricing.ComputeCatalogService, []pricing.CatalogPage{{ObservedAt: fixedClock(), Response: raw}})
	if err != nil {
		t.Fatal(err)
	}
	return p, c
}
func TestPlannedInternetUsesMaximumNotSumAndPreservesBindings(t *testing.T) {
	p, c := internetCostFixture(t)
	at := fixedClock()
	v, err := c.PricePlannedInternet(p, 3600, 1<<30, at)
	if err != nil || !v.FreshFor(p, 3600, 1<<30, at) {
		t.Fatal(err)
	}
	n, err := v.Micros(p, 3600, 1<<30, at)
	if err != nil || n != 230000 {
		t.Fatal("expected highest of 14 destination charges", n, err)
	}
	for _, duration := range []int64{60, 86400} {
		v, err := c.PricePlannedInternet(p, duration, 1<<30, at)
		if err != nil || v.micros != 230000 {
			t.Fatal("bytes were multiplied by interval", err)
		}
	}
	if v.FreshFor(p, 3601, 1<<30, at) || v.FreshFor(p, 3600, 1, at) || v.FreshFor(p, 3600, 1<<30, c.validUntil) || v.FreshFor(p, 3600, 1<<30, at.Add(-time.Second)) || v.FreshFor(provision.Plan{}, 3600, 1<<30, at) {
		t.Fatal("receipt escaped scope")
	}
	raw := v.JSON()
	raw[0] = 0
	if !json.Valid(v.JSON()) {
		t.Fatal("mutable receipt")
	}
	var receipt struct {
		Candidates []json.RawMessage `json:"destinationCandidates"`
		Complete   bool              `json:"completeDeploymentEstimate"`
		Basis      string            `json:"estimateBasis"`
	}
	if err = json.Unmarshal(v.JSON(), &receipt); err != nil || len(receipt.Candidates) != 14 || receipt.Complete || receipt.Basis != "maximum-destination-charge-for-total-bytes" {
		t.Fatal("lost basis", err)
	}
	for _, change := range []func(*PricingCatalog){func(c *PricingCatalog) { c.request.Account = "other@example.invalid" }, func(c *PricingCatalog) { c.request.Project = "other-project" }, func(c *PricingCatalog) { c.request.Region = "europe-west1" }, func(c *PricingCatalog) { c.request.Service = pricing.NetworkingCatalogService }, func(c *PricingCatalog) { c.validUntil = at }} {
		changed := c
		change(&changed)
		v, err := changed.PricePlannedInternet(p, 3600, 1<<30, at)
		if err == nil || len(v.JSON()) != 0 {
			t.Fatal("foreign or stale quote")
		}
	}
	for _, b := range []int64{-1, math.MaxInt64} {
		v, err := c.PricePlannedInternet(p, 3600, b, at)
		if b == -1 && (err == nil || len(v.JSON()) != 0) {
			t.Fatal("negative bytes accepted")
		}
		if b == math.MaxInt64 && (err != nil || v.micros <= 0) {
			t.Fatal("large byte count overflowed", err)
		}
	}
	zero, err := c.PricePlannedInternet(p, 3600, 0, at)
	if err != nil || zero.micros != 0 || len(zero.quotes) != 14 {
		t.Fatal("zero must retain all rates", err)
	}
}

func TestObserveInternetRequiresCompleteCatalog(t *testing.T) {
	plan, catalog := internetCostFixture(t)
	at := fixedClock()
	for _, fault := range []string{"success", "catalog failed", "warning", "canceled", "rollback"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, _, _ := publicBootSourceClient(t)
			c.evidenceTTL = time.Minute
			script := "#!/bin/sh\ncase \"$6\" in\n"
			for _, service := range []string{pricing.ComputeCatalogService} {
				var skus []json.RawMessage
				quotes, err := catalog.catalog.SelectPremiumInternetDestinations("us-central1", at)
				if err != nil {
					t.Fatal(err)
				}
				for _, q := range quotes {
					skus = append(skus, q.JSON())
				}
				raw, err := json.Marshal(map[string]any{"skus": skus})
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(raw), "'") {
					t.Fatal("fixture shell quote")
				}
				script += "*" + service + "*) "
				if fault == "catalog failed" {
					script += "exit 1;;\n"
					continue
				}
				if fault == "warning" {
					script += "printf 'SYNTHETIC_SECRET' >&2; "
				}
				script += "printf '%s' '" + string(raw) + "';;\n"
			}
			script += "*) exit 9;; esac\n"
			python := filepath.Join(t.TempDir(), "python")
			if err := os.WriteFile(python, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			info, _ := json.Marshal(map[string]any{"basic": map[string]string{"python_location": python, "python_version": "3.13.5 (main)", "version": "586.0.0"}, "installation": map[string]string{"sdk_root": filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable))}})
			scriptResponse(t, sdk, "info", string(info), 0)
			if fault == "rollback" {
				n := 0
				c.clock = func() time.Time {
					n++
					if n > 1 {
						return at.Add(-time.Second)
					}
					return at
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}

			got, err := c.ObservePlannedInternetCost(ctx, plan, 3600, 1<<30)
			if fault == "success" {
				if err != nil || !got.FreshFor(plan, 3600, 1<<30, at) {
					t.Fatal("complete catalogs rejected", err)
				}
			} else if err == nil || got.JSON() != nil {
				t.Fatal("partial receipt")
			}
			if err != nil && strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("provider secret leaked")
			}
			if fault == "canceled" && len(commandLog(t, sdk)) != 0 {
				t.Fatal("cancellation reached provider")
			}
		})
	}
}

func TestPlannedInternetRejectsLegacyUnspecifiedTierEvenAtZeroBytes(t *testing.T) {
	p, c := internetCostFixture(t)
	review, err := p.Review(fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	raw := bytes.Replace(p.JSON(), []byte(`"autoNetworkTier":"PREMIUM",`), nil, 1)
	raw = bytes.Replace(raw, []byte(`"documentSha256":"`+review.DocumentSHA256+`"`), []byte(`"documentSha256":""`), 1)
	hash := sha256.Sum256(raw)
	raw = bytes.Replace(raw, []byte(`"documentSha256":""`), []byte(`"documentSha256":"`+hex.EncodeToString(hash[:])+`"`), 1)
	legacy, err := provision.Parse(raw)
	if err != nil {
		t.Fatal("legacy inspection failed", err)
	}
	v, err := c.PricePlannedInternet(legacy, 3600, 0, fixedClock())
	if err == nil || len(v.JSON()) != 0 {
		t.Fatal("project default substituted for reviewed tier")
	}
}
