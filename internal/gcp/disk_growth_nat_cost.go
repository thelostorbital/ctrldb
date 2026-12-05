// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"time"
)

// Attach observed capacity floors to the exact monthly estimate. Inventory can
// shorten the receipt lifetime but cannot renew a quote or change any amount.
func bindDiskGrowthNATCost(source *diskGrowthSource, monthly diskGrowthMonthlyCost, nat diskGrowthNAT, now time.Time) (diskGrowthMonthlyCost, error) {
	fail := func() (diskGrowthMonthlyCost, error) {
		return diskGrowthMonthlyCost{}, catalogReadError(ReadFailureInvalid)
	}
	wire, workload, ok := growthMonthlyWorkloadFromCost(source, monthly, now)
	if !ok || monthly.nat != nil || len(wire.NATInventory) != 0 || !iamValidUTC(now) || now.Before(monthly.observedAt) || !now.Before(monthly.validUntil) || nat.sourceSHA != monthly.sourceSHA || !nat.coveredBy(source, workload.Network.NAT.ExternalIPs, now) {
		return fail()
	}
	if nat.validUntil.Before(monthly.validUntil) {
		monthly.validUntil = nat.validUntil
	}
	wire.ValidUntil = monthly.validUntil
	wire.NATInventory = nat.JSON()
	raw, err := json.Marshal(wire)
	if err != nil {
		return fail()
	}
	nat.document = nat.JSON()
	monthly.document, monthly.documentSHA, monthly.nat = raw, backupHash(raw), &nat
	return monthly, nil
}

func growthMonthlyNATCovered(source *diskGrowthSource, monthly diskGrowthMonthlyCost, now time.Time) bool {
	if monthly.nat == nil {
		return false
	}
	wire, workload, ok := growthMonthlyWorkloadFromCost(source, monthly, now)
	return ok && monthly.natCovered(source, wire, workload, now)
}

// wire and workload are validated together for monthly by
// growthMonthlyWorkloadFromCost in the same call, as in retainedCovered.
func (monthly diskGrowthMonthlyCost) natCovered(source *diskGrowthSource, wire diskGrowthMonthlyWire, workload growthMonthlyWorkload, now time.Time) bool {
	return monthly.nat != nil && monthly.nat.sourceSHA == monthly.sourceSHA && monthly.nat.coveredBy(source, workload.Network.NAT.ExternalIPs, now) && !monthly.validUntil.After(monthly.nat.validUntil) && bytes.Equal(wire.NATInventory, monthly.nat.JSON())
}
