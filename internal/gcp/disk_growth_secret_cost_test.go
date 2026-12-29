// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func growthCostSecretsFixture(t *testing.T, source *diskGrowthSource, now time.Time, ttl time.Duration) diskGrowthSecrets {
	t.Helper()
	v, err := observeGrowthSecrets(context.Background(), source, func() time.Time { return now }, ttl, growthSecretReads{
		identity: func(context.Context) (string, error) { return source.number, nil },
		metadata: func(_ context.Context, target growthSecretTarget) ([]byte, error) {
			kind := target.Identity.Key
			if !strings.HasPrefix(kind, "access-") {
				kind = "escrow-" + kind
			}
			prefix := "deployment-" + kind + "-" + source.approval.Scope().OperationID + "-" + kind
			var result growthCreationResult
			if json.Unmarshal(source.files[prefix+".result.json"], &result) != nil {
				t.Fatal("fixture result")
			}
			return result.Response, nil
		},
		versions: func(_ context.Context, target growthSecretTarget) ([]byte, error) {
			var replicas []map[string]string
			for _, region := range target.Regions {
				replicas = append(replicas, map[string]string{"location": region})
			}
			return growthSourceJSON(t, []map[string]any{{"name": target.Identity.Name + "/versions/1", "createTime": target.Identity.CreatedAt, "state": "DISABLED", "etag": `"fictional-version"`, "replicationStatus": map[string]any{"userManaged": map[string]any{"replicas": replicas}}}}), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestDiskGrowthCostReviewRequiresBoundSecretCoverage(t *testing.T) {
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
	monthly, err = bindDiskGrowthNATCost(source, monthly, growthCostNATFixture(t, source, now, time.Minute), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := prepareDiskGrowthCostReview(source, monthly, old, next, now); err == nil {
		t.Fatal("missing secret inventory accepted")
	}
	inventory := growthCostSecretsFixture(t, source, now, 20*time.Second)
	bound, err := bindDiskGrowthSecretCost(source, monthly, inventory, now)
	if err != nil {
		t.Fatal(err)
	}
	review, err := prepareDiskGrowthCostReview(source, bound, old, next, now)
	if err != nil || review.cost.ValidUntil != inventory.validUntil || bound.totalMicros != monthly.totalMicros || bound.observedAt != monthly.observedAt {
		t.Fatal("binding changed cost or lifetime", err)
	}
	if _, err := bindDiskGrowthSecretCost(source, bound, inventory, now); err == nil {
		t.Fatal("rebinding accepted")
	}
	for _, fault := range []string{"zero", "source", "expired", "future", "undercoverage", "receipt", "missing private", "replaced receipt", "renewed lifetime"} {
		t.Run(fault, func(t *testing.T) {
			v, m, at := inventory, monthly, now
			switch fault {
			case "zero":
				v = diskGrowthSecrets{}
			case "source":
				v.sourceSHA = ""
			case "expired":
				at = inventory.validUntil
			case "future":
				v.observedAt = now.Add(time.Second)
			case "undercoverage":
				v.billableReplicas++
			case "receipt":
				m.document = []byte(`{}`)
			case "missing private":
				m = bound
				m.secrets = nil
			case "replaced receipt":
				m = bound
				var wire diskGrowthMonthlyWire
				if json.Unmarshal(m.document, &wire) != nil {
					t.Fatal("wire")
				}
				wire.SecretInventory = json.RawMessage(`{}`)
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
			} else if _, err := bindDiskGrowthSecretCost(source, m, v, at); err == nil {
				t.Fatal("invalid inventory bound")
			}
		})
	}
	before := bound.JSON()
	inventory.document[0] = '!'
	inventory.inventories[0].BillableReplicas++
	if !bytes.Equal(before, bound.JSON()) || !growthMonthlySecretsCovered(source, bound, now) {
		t.Fatal("input alias")
	}
}
