// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"
)

func growthCostNATFixture(t *testing.T, source *diskGrowthSource, now time.Time, ttl time.Duration) diskGrowthNAT {
	t.Helper()
	v, err := observeGrowthNAT(context.Background(), source, func() time.Time { return now }, ttl, growthNATReads{
		identity: func(context.Context) (string, error) { return source.number, nil },
		router: func(_ context.Context, target growthRouterTarget) ([]byte, error) {
			return bytes.Clone(target.router), nil
		},
		addresses: func(_ context.Context, target growthRouterTarget) ([]byte, error) {
			return growthSourceJSON(t, map[string]any{"result": []any{map[string]any{"natName": target.natName, "natIpInfoMappings": []any{map[string]string{"natIp": "203.0.113.11", "usage": "UNUSED", "mode": "AUTO"}}}}}), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestDiskGrowthCostReviewRequiresBoundNATCoverage(t *testing.T) {
	source, u, month, now := growthMonthlyWorkloadFixture(t)
	shape, catalogs := growthMonthlyCatalogFixture(t, source, u, month, now)
	old, next := source.data.SizeGiB, source.data.SizeGiB+25
	monthly, err := priceDiskGrowthMonthly(source, shape, u, catalogs, old, next, month, now)
	if err != nil {
		t.Fatal(err)
	}
	monthly, err = bindDiskGrowthRetainedCost(source, monthly, growthCostRetainedFixture(t, source, now, time.Minute), now)
	if err != nil {
		t.Fatal(err)
	}
	monthly, err = bindDiskGrowthSecretCost(source, monthly, growthCostSecretsFixture(t, source, now, time.Minute), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := prepareDiskGrowthCostReview(source, monthly, old, next, now); err == nil {
		t.Fatal("missing NAT inventory accepted")
	}
	inventory := growthCostNATFixture(t, source, now, 20*time.Second)
	bound, err := bindDiskGrowthNATCost(source, monthly, inventory, now)
	if err != nil {
		t.Fatal(err)
	}
	review, err := prepareDiskGrowthCostReview(source, bound, old, next, now)
	if err != nil || review.cost.ValidUntil != inventory.validUntil || bound.totalMicros != monthly.totalMicros || bound.observedAt != monthly.observedAt {
		t.Fatal("binding changed cost or lifetime", err)
	}
	if _, err := bindDiskGrowthNATCost(source, bound, inventory, now); err == nil {
		t.Fatal("rebinding accepted")
	}
	for _, fault := range []string{"zero", "source", "expired", "future", "undercoverage", "receipt", "missing private", "replaced receipt", "renewed lifetime"} {
		t.Run(fault, func(t *testing.T) {
			v, m, at := inventory, monthly, now
			switch fault {
			case "zero":
				v = diskGrowthNAT{}
			case "source":
				v.sourceSHA = ""
			case "expired":
				at = inventory.validUntil
			case "future":
				v.observedAt = now.Add(time.Second)
			case "undercoverage":
				v.externalIPs++
			case "receipt":
				m.document = []byte(`{}`)
			case "missing private":
				m = bound
				m.nat = nil
			case "replaced receipt":
				m = bound
				var wire diskGrowthMonthlyWire
				if json.Unmarshal(m.document, &wire) != nil {
					t.Fatal("wire")
				}
				wire.NATInventory = json.RawMessage(`{}`)
				m.document, _ = json.Marshal(wire)
				m.documentSHA = backupHash(m.document)
			case "renewed lifetime":
				m = bound
				m.validUntil = inventory.validUntil.Add(time.Second)
			}
			if fault == "missing private" || fault == "replaced receipt" || fault == "renewed lifetime" {
				if _, err := prepareDiskGrowthCostReview(source, m, old, next, at); err == nil {
					t.Fatal("invalid binding admitted")
				}
			} else if _, err := bindDiskGrowthNATCost(source, m, v, at); err == nil {
				t.Fatal("invalid inventory bound")
			}
		})
	}
	before := bound.JSON()
	inventory.document[0] = '!'
	inventory.externalIPs++
	if !bytes.Equal(before, bound.JSON()) || !growthMonthlyNATCovered(source, bound, now) {
		t.Fatal("input alias")
	}
}
