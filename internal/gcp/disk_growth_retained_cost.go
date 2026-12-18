// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"time"
)

// Decode the original priced assumptions and re-run their consistency checks;
// a separately supplied workload must never cover different priced quantities.
func growthMonthlyWorkloadFromCost(source *diskGrowthSource, monthly diskGrowthMonthlyCost, now time.Time) (diskGrowthMonthlyWire, growthMonthlyWorkload, bool) {
	var wire diskGrowthMonthlyWire
	var workload struct{ Workload growthMonthlyWorkload }
	if source == nil || !source.unchanged() || monthly.documentSHA != backupHash(monthly.document) || decodeVersionJSON(monthly.document, &wire) != nil || json.Unmarshal(wire.Workload, &workload) != nil {
		return wire, workload.Workload, false
	}
	canonical, err := json.Marshal(wire)
	if err != nil || !bytes.Equal(canonical, monthly.document) || wire.SourceSHA256 != monthly.sourceSHA || wire.Month != monthly.month || wire.ObservedAt != monthly.observedAt || wire.ValidUntil != monthly.validUntil {
		return wire, workload.Workload, false
	}
	checked, err := checkGrowthMonthlyWorkload(source, workload.Workload, monthly.month, now)
	return wire, workload.Workload, err == nil && checked.sourceSHA == monthly.sourceSHA && bytes.Equal(checked.JSON(), wire.Workload)
}

// Attach observed capacity floors to the exact monthly estimate. Inventory can
// shorten the receipt lifetime but cannot renew a quote or change any amount.
func bindDiskGrowthRetainedCost(source *diskGrowthSource, monthly diskGrowthMonthlyCost, retained diskGrowthRetained, now time.Time) (diskGrowthMonthlyCost, error) {
	fail := func() (diskGrowthMonthlyCost, error) {
		return diskGrowthMonthlyCost{}, catalogReadError(ReadFailureInvalid)
	}
	wire, workload, ok := growthMonthlyWorkloadFromCost(source, monthly, now)
	if !ok || monthly.retained != nil || len(wire.RetainedStorage) != 0 || !iamValidUTC(now) || now.Before(monthly.observedAt) || !now.Before(monthly.validUntil) || retained.sourceSHA != monthly.sourceSHA || !retained.coveredBy(source, workload, now) {
		return fail()
	}
	if retained.validUntil.Before(monthly.validUntil) {
		monthly.validUntil = retained.validUntil
	}
	wire.ValidUntil = monthly.validUntil
	wire.RetainedStorage = retained.JSON()
	raw, err := json.Marshal(wire)
	if err != nil {
		return fail()
	}
	retained.document = retained.JSON()
	retained.buckets = append([]growthRetainedBucket(nil), retained.buckets...)
	monthly.document, monthly.documentSHA, monthly.retained = raw, backupHash(raw), &retained
	return monthly, nil
}

func growthMonthlyRetainedCovered(source *diskGrowthSource, monthly diskGrowthMonthlyCost, now time.Time) bool {
	if monthly.retained == nil {
		return false
	}
	wire, workload, ok := growthMonthlyWorkloadFromCost(source, monthly, now)
	return ok && monthly.retainedCovered(source, wire, workload, now)
}

// The wire and workload must come from growthMonthlyWorkloadFromCost for this
// monthly value in the same validation call. Inventory checks still re-read
// the original source records and enforce their own coverage and time bounds.
func (monthly diskGrowthMonthlyCost) retainedCovered(source *diskGrowthSource, wire diskGrowthMonthlyWire, workload growthMonthlyWorkload, now time.Time) bool {
	return monthly.retained != nil && monthly.retained.sourceSHA == monthly.sourceSHA && monthly.retained.coveredBy(source, workload, now) && !monthly.validUntil.After(monthly.retained.validUntil) && bytes.Equal(wire.RetainedStorage, monthly.retained.JSON())
}
