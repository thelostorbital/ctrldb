// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"testing"
	"time"
)

func TestOriginalVMMaintenanceDraftFixesOriginalIdentityBeforeObservations(t *testing.T) {
	b, fixture, now := originalMaintenanceFixture(t)
	u, month := growthMonthlyWorkloadForSource(t, b.source, now)
	shape, catalogs := growthMonthlyCatalogFixture(t, b.source, u, month, now)
	shape.ValidUntil = now.Add(time.Hour)
	for key, catalog := range catalogs {
		catalog.validUntil = now.Add(time.Hour)
		catalogs[key] = catalog
	}
	monthly, err := priceDiskGrowthMonthly(b.source, shape, u, catalogs, b.source.data.SizeGiB, b.source.data.SizeGiB+1, month, now)
	if err != nil {
		t.Fatal("priced workload", err)
	}
	monthly = bindGrowthCostFixture(t, b.source, monthly, now, time.Hour)
	cost, err := prepareOriginalVMMaintenanceCost(b, monthly, now)
	if err != nil {
		t.Fatal("modeled cost", err)
	}
	h, err := prepareOriginalVMMaintenanceDraft(b, fixture.OperationID, "stop", cost, now)
	if err != nil || !h.current(now) || h.review.ServiceEvidenceSHA256 != originalMaintenancePreviewHash ||
		h.review.ResourceObservationSHA256 != originalMaintenancePreviewHash || h.review.Instance != fixture.Instance ||
		h.review.RecoverySHA256 != b.recovery.digest || h.review.Cost != cost.cost || !bytes.Equal(h.review.ApplyPlan, b.source.plan.JSON()) {
		t.Fatal("draft failed to bind original creation, recovery and cost", err)
	}
	final := *h
	final.review.ServiceEvidenceSHA256 = backupHash([]byte("ledger"))
	final.review.ResourceObservationSHA256 = backupHash([]byte("resources"))
	final.digest, err = final.review.SHA256()
	if err != nil || final.current(now) {
		t.Fatal("changed draft retained validated history authority", err)
	}
	validated, err := readOriginalVMMaintenanceHistory(b.source.directory, growthSourceJSON(t, final.review), now)
	if err != nil || !validated.current(now) {
		t.Fatal("final review fixture", err)
	}
	derived, ok := validated.observationDraft(now)
	if !ok || derived.digest != h.digest || !bytes.Equal(growthSourceJSON(t, derived.review), growthSourceJSON(t, h.review)) {
		t.Fatal("final review changed fields other than observation hashes")
	}
	for _, fault := range []string{"other action", "same operation", "foreign operation", "expired cost", "changed cost", "stale basis", "wrong source"} {
		t.Run(fault, func(t *testing.T) {
			candidate := *b
			c := cost
			op, action := fixture.OperationID, "stop"
			switch fault {
			case "other action":
				action = "reset"
			case "same operation":
				op = b.source.approval.Scope().OperationID
			case "foreign operation":
				op = "foreign"
			case "expired cost":
				c.cost.ValidUntil = now
			case "changed cost":
				c.cost.RunningMonthlyMicros++
			case "stale basis":
				recovery := *b.recovery
				recovery.validUntil = now
				candidate.recovery = &recovery
			case "wrong source":
				c.sourceSHA = backupHash([]byte("foreign"))
			}
			if got, err := prepareOriginalVMMaintenanceDraft(&candidate, op, action, c, now); err == nil || got != nil {
				t.Fatal("invalid draft accepted", fault)
			}
		})
	}
	if h.current(h.review.ValidUntil) || !h.review.ValidAt(now.Add(time.Minute)) {
		t.Fatal("draft review lifetime incorrect")
	}
}
