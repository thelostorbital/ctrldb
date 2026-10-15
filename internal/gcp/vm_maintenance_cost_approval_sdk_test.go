// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

func TestOriginalVMMaintenanceApprovedCostThroughSDK(t *testing.T) {
	f := growthReviewFixture(t)
	c, _, path := growthControllerStorageSDK(t, f)
	u := growthControllerCostSDK(t, f, path)
	b, s := f.basis, f.basis.source
	shape, catalogs := growthMonthlyCatalogFixture(t, s, u, f.month, f.now)
	shape.ValidUntil = f.now.Add(time.Hour)
	for key, catalog := range catalogs {
		catalog.validUntil = f.now.Add(time.Hour)
		catalogs[key] = catalog
	}
	monthly, err := priceDiskGrowthMonthly(s, shape, u, catalogs, s.data.SizeGiB, s.data.SizeGiB+1, f.month, f.now)
	if err != nil {
		t.Fatal("saved priced workload", err)
	}
	monthly = bindGrowthCostFixture(t, s, monthly, f.now, time.Hour)
	cost, err := prepareOriginalVMMaintenanceCost(b, monthly, c.clock().UTC())
	if err != nil {
		t.Fatal("saved maintenance scenarios", err)
	}
	draft, err := prepareOriginalVMMaintenanceDraft(b, f.operation, "stop", cost, c.clock().UTC())
	if err != nil {
		t.Fatal("original maintenance draft", err)
	}
	review := draft.review
	review.ServiceEvidenceSHA256 = backupHash([]byte("synthetic complete ledger"))
	review.ResourceObservationSHA256 = backupHash([]byte("synthetic fresh snapshot"))
	reviewRaw, err := json.Marshal(review)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := review.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	approval, err := control.PrepareVMMaintenanceApproval(reviewRaw, review.OperationID, review.Account, digest, review.Environment, review.CreatedAt)
	if err != nil {
		t.Fatal("review approval", err)
	}
	comparison, err := c.CompareOriginalVMMaintenanceCost(context.Background(), s.directory, approval, cost.RunningJSON(), cost.RetainedJSON())
	var result struct {
		Schema, ApprovalSHA256 string
		AssumptionsMatch       bool
	}
	if err != nil || json.Unmarshal(comparison, &result) != nil || result.Schema != "OriginalVMMaintenanceCostComparisonV1" ||
		result.ApprovalSHA256 != approval.Scope().EnvelopeSHA256 || !result.AssumptionsMatch {
		t.Fatal("concrete SDK repricing refused", err)
	}
	raw, err := os.ReadFile(path)
	var state storageFactorySDKState
	if err != nil || json.Unmarshal(raw, &state) != nil || state.PricingReads == 0 || len(state.Events) != 0 {
		t.Fatal("pricing was not fresh or caused provider mutation", err)
	}
}
