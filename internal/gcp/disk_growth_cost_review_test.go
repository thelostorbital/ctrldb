// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"testing"
	"time"
)

func TestDiskGrowthCostReviewBindsReceiptsCeilingAndFreshness(t *testing.T) {
	source, u, month, now := growthMonthlyWorkloadFixture(t)
	shape, catalogs := growthMonthlyCatalogFixture(t, source, u, month, now)
	shape.ValidUntil = now.Add(time.Hour)
	for key, c := range catalogs {
		c.validUntil = shape.ValidUntil
		catalogs[key] = c
	}
	old, next := source.data.SizeGiB, source.data.SizeGiB+25
	monthly, err := priceDiskGrowthMonthly(source, shape, u, catalogs, old, next, month, now)
	if err != nil {
		t.Fatal(err)
	}
	monthly = bindGrowthCostFixture(t, source, monthly, now, time.Hour)
	got, err := prepareDiskGrowthCostReview(source, monthly, old, next, now)
	if err != nil {
		t.Fatal(err)
	}
	if got.cost.CurrentMonthlyMicros != monthly.baselineMicros || got.cost.IncrementMonthlyMicros != monthly.incrementMicros || got.cost.TotalMonthlyMicros != monthly.totalMicros || got.cost.CurrentForecastSHA256 != backupHash(got.CurrentJSON()) || got.cost.IncrementForecastSHA256 != backupHash(got.IncrementJSON()) || got.cost.ValidUntil != now.Add(provision.DiskGrowthReviewValidity) {
		t.Fatal("unbound review or widened lifetime")
	}
	if !bytes.Equal(got.CurrentJSON(), monthly.JSON()) {
		t.Fatal("current receipt substituted")
	}
	var increment struct {
		MonthlyForecastSHA256                       string
		CurrentDataGiB, NewDataGiB, IncrementMicros int64
		Quote                                       json.RawMessage
	}
	if json.Unmarshal(got.IncrementJSON(), &increment) != nil || increment.MonthlyForecastSHA256 != got.cost.CurrentForecastSHA256 || increment.CurrentDataGiB != old || increment.NewDataGiB != next || increment.IncrementMicros != monthly.incrementMicros || !bytes.Equal(increment.Quote, monthly.incrementDocument) {
		t.Fatal("increment lost binding")
	}
	a, b := got.CurrentJSON(), got.IncrementJSON()
	a[0] = 0
	b[0] = 0
	if !json.Valid(got.CurrentJSON()) || !json.Valid(got.IncrementJSON()) {
		t.Fatal("receipt aliases")
	}
	for _, fault := range []string{"nil source", "zero cost", "source hash", "document", "increment document", "baseline", "increment", "total", "old size", "new size", "stale", "future", "expiry", "month", "seconds"} {
		t.Run(fault, func(t *testing.T) {
			c := monthly
			s := source
			at := now
			oldSize, newSize := old, next
			switch fault {
			case "nil source":
				s = nil
			case "zero cost":
				c = diskGrowthMonthlyCost{}
			case "source hash":
				c.sourceSHA = ""
			case "document":
				c.document = []byte(`{}`)
			case "increment document":
				c.incrementDocument = []byte(`{}`)
			case "baseline":
				c.baselineMicros++
			case "increment":
				c.incrementMicros++
			case "total":
				c.totalMicros++
			case "old size":
				oldSize++
			case "new size":
				newSize++
			case "stale":
				at = now.Add(observation.MaxEvidenceLifetime + time.Nanosecond)
			case "future":
				at = now.Add(-time.Nanosecond)
			case "expiry":
				c.validUntil = now
			case "month":
				c.month = month.AddDate(0, 1, 0)
			case "seconds":
				c.seconds--
			}
			if result, e := prepareDiskGrowthCostReview(s, c, oldSize, newSize, at); e == nil || result.CurrentJSON() != nil || result.IncrementJSON() != nil {
				t.Fatal("invalid cost review accepted")
			}
		})
	}
	boundary, err := prepareDiskGrowthCostReview(source, monthly, old, next, now.Add(5*time.Minute))
	if err != nil || boundary.cost != got.cost {
		t.Fatal("five-minute boundary rejected or renewed", err)
	}
	// Fault-inject a structurally matching private subtotal above the source
	// policy to exercise the ceiling independently of receipt mismatch checks.
	policy, err := source.plan.Review(approvedAt(source.approval))
	if err != nil || !policy.EnforceCostCeiling {
		t.Fatal("fixture policy", err)
	}
	high := monthly
	high.baselineMicros = policy.MonthlyCostCeilingMicros
	high.totalMicros = high.baselineMicros + high.incrementMicros
	var wire diskGrowthMonthlyWire
	if json.Unmarshal(high.document, &wire) != nil {
		t.Fatal("fixture receipt")
	}
	wire.BaselineMicros, wire.TotalMicros = high.baselineMicros, high.totalMicros
	high.document, err = json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	high.documentSHA = backupHash(high.document)
	if result, e := prepareDiskGrowthCostReview(source, high, old, next, now); e == nil || result.CurrentJSON() != nil {
		t.Fatal("monthly policy ceiling bypassed")
	}
}
