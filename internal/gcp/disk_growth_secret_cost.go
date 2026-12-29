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
func bindDiskGrowthSecretCost(source *diskGrowthSource, monthly diskGrowthMonthlyCost, secrets diskGrowthSecrets, now time.Time) (diskGrowthMonthlyCost, error) {
	fail := func() (diskGrowthMonthlyCost, error) {
		return diskGrowthMonthlyCost{}, catalogReadError(ReadFailureInvalid)
	}
	wire, workload, ok := growthMonthlyWorkloadFromCost(source, monthly, now)
	if !ok || monthly.secrets != nil || len(wire.SecretInventory) != 0 || !iamValidUTC(now) || now.Before(monthly.observedAt) || !now.Before(monthly.validUntil) || secrets.sourceSHA != monthly.sourceSHA || !secrets.coveredBy(source, workload.Services.Protection.ActiveVersionReplicas, now) {
		return fail()
	}
	if secrets.validUntil.Before(monthly.validUntil) {
		monthly.validUntil = secrets.validUntil
	}
	wire.ValidUntil = monthly.validUntil
	wire.SecretInventory = secrets.JSON()
	raw, err := json.Marshal(wire)
	if err != nil {
		return fail()
	}
	secrets.document = secrets.JSON()
	secrets.inventories = append([]growthSecretInventory(nil), secrets.inventories...)
	monthly.document, monthly.documentSHA, monthly.secrets = raw, backupHash(raw), &secrets
	return monthly, nil
}

func growthMonthlySecretsCovered(source *diskGrowthSource, monthly diskGrowthMonthlyCost, now time.Time) bool {
	if monthly.secrets == nil {
		return false
	}
	wire, workload, ok := growthMonthlyWorkloadFromCost(source, monthly, now)
	return ok && monthly.secretsCovered(source, wire, workload, now)
}

// wire and workload are validated together for monthly by
// growthMonthlyWorkloadFromCost in the same call, as in retainedCovered.
func (monthly diskGrowthMonthlyCost) secretsCovered(source *diskGrowthSource, wire diskGrowthMonthlyWire, workload growthMonthlyWorkload, now time.Time) bool {
	return monthly.secrets != nil && monthly.secrets.sourceSHA == monthly.sourceSHA && monthly.secrets.coveredBy(source, workload.Services.Protection.ActiveVersionReplicas, now) && !monthly.validUntil.After(monthly.secrets.validUntil) && bytes.Equal(wire.SecretInventory, monthly.secrets.JSON())
}
