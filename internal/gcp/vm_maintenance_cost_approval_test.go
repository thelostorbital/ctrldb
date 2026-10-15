// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

func TestOriginalVMMaintenanceApprovedCostRepricesOnlyExactWorkload(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Add(-24*time.Hour).Truncate(time.Second).Format(time.RFC3339Nano))
	b, fixture, fixtureNow := originalMaintenanceFixture(t)
	s := b.source
	u, month := growthMonthlyWorkloadForSource(t, s, fixtureNow)
	shape, catalogs := growthMonthlyCatalogFixture(t, s, u, month, fixtureNow)
	shape.ValidUntil = fixtureNow.Add(time.Hour)
	for key, catalog := range catalogs {
		catalog.validUntil = fixtureNow.Add(time.Hour)
		catalogs[key] = catalog
	}
	monthly, err := priceDiskGrowthMonthly(s, shape, u, catalogs, s.data.SizeGiB, s.data.SizeGiB+1, month, fixtureNow)
	if err != nil {
		t.Fatal("priced approved workload", err)
	}
	monthly = bindGrowthCostFixture(t, s, monthly, fixtureNow, time.Hour)
	cost, err := prepareOriginalVMMaintenanceCost(b, monthly, time.Now().UTC())
	if err != nil {
		t.Fatal("approved cost", err)
	}
	draft, err := prepareOriginalVMMaintenanceDraft(b, fixture.OperationID, "stop", cost, time.Now().UTC())
	if err != nil {
		t.Fatal("review draft", err)
	}
	review := draft.review
	review.ServiceEvidenceSHA256 = backupHash([]byte("completed backup ledger"))
	review.ResourceObservationSHA256 = backupHash([]byte("provider and host observation"))
	raw, err := json.Marshal(review)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := review.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	approval, err := control.PrepareVMMaintenanceApproval(raw, review.OperationID, review.Account, digest, review.Environment, review.CreatedAt)
	if err != nil {
		t.Fatal("approved review", err)
	}
	now := time.Now().UTC()
	history, err := readOriginalVMMaintenanceHistory(s.directory, raw, now)
	if err != nil {
		t.Fatal("original history", err)
	}
	running, retained := cost.RunningJSON(), cost.RetainedJSON()
	parsed, err := originalMaintenanceApprovedWorkload(history, approval, running, retained, now)
	if err != nil || !bytes.Equal(parsed.monthly.Workload, monthlyDocumentWorkload(t, monthly.JSON())) {
		t.Fatal("approved workload missing", err)
	}
	comparison, err := compareOriginalVMMaintenanceApprovedCost(history, approval, running, retained, cost, time.Now().UTC())
	var result struct {
		Schema, ApprovalSHA256, ApprovedRunningSHA256, ApprovedRetainedSHA256 string
		AssumptionsMatch, CompleteWorkloadCoverage                            bool
		CurrentRunning, CurrentRetained                                       json.RawMessage
	}
	if err != nil || json.Unmarshal(comparison, &result) != nil || result.Schema != "OriginalVMMaintenanceCostComparisonV1" ||
		result.ApprovalSHA256 != approval.Scope().EnvelopeSHA256 || result.ApprovedRunningSHA256 != review.Cost.RunningForecastSHA256 ||
		result.ApprovedRetainedSHA256 != review.Cost.RetainedForecastSHA256 || !result.AssumptionsMatch || result.CompleteWorkloadCoverage ||
		!bytes.Equal(result.CurrentRunning, running) || !bytes.Equal(result.CurrentRetained, retained) {
		t.Fatal("current approved cost comparison missing", err)
	}
	// A stop can reduce an already increased running bill, without approving
	// any increase to the modeled charges retained after shutdown.
	higherCompute := syntheticMaintenancePriceChange(t, cost, 100, 0)
	if _, err := compareOriginalVMMaintenanceApprovedCost(history, approval, running, retained, higherCompute, time.Now().UTC()); err != nil {
		t.Fatal("safe stop refused when only running compute rose", err)
	}
	restart := review
	restart.Action = "restart"
	restartRaw, err := json.Marshal(restart)
	if err != nil {
		t.Fatal(err)
	}
	restartDigest, err := restart.SHA256()
	if err != nil {
		t.Fatal("restart review", err)
	}
	restartApproval, err := control.PrepareVMMaintenanceApproval(restartRaw, restart.OperationID, restart.Account, restartDigest, restart.Environment, restart.CreatedAt)
	if err != nil {
		t.Fatal("restart approval", err)
	}
	restartHistory, err := readOriginalVMMaintenanceHistory(s.directory, restartRaw, time.Now().UTC())
	if err != nil {
		t.Fatal("restart history", err)
	}
	if receipt, err := compareOriginalVMMaintenanceApprovedCost(restartHistory, restartApproval, running, retained, higherCompute, time.Now().UTC()); err == nil || receipt != nil {
		t.Fatal("restart admitted higher running bill")
	}
	higherRetained := syntheticMaintenancePriceChange(t, cost, 100, 10)
	if receipt, err := compareOriginalVMMaintenanceApprovedCost(history, approval, running, retained, higherRetained, time.Now().UTC()); err == nil || receipt != nil {
		t.Fatal("stop admitted higher retained bill")
	}
	for _, fault := range []string{"running receipt", "retained receipt", "stale approval", "stale current price", "foreign history", "changed workload", "higher retained charge"} {
		t.Run(fault, func(t *testing.T) {
			candidateRunning, candidateRetained := bytes.Clone(running), bytes.Clone(retained)
			candidateFresh := cost
			candidateHistory := history
			at := time.Now().UTC()
			switch fault {
			case "running receipt":
				candidateRunning[0] = '!'
			case "retained receipt":
				candidateRetained[0] = '!'
			case "stale approval":
				at = approval.ValidUntil()
			case "stale current price":
				candidateFresh.cost.ValidUntil = at
			case "foreign history":
				copy := *history
				copy.digest = backupHash([]byte("foreign review"))
				candidateHistory = &copy
			case "changed workload":
				changed := u
				changed.InternetBytes++
				other, err := priceDiskGrowthMonthly(s, shape, changed, catalogs, s.data.SizeGiB, s.data.SizeGiB+1, month, fixtureNow)
				if err != nil {
					t.Fatal("changed workload fixture", err)
				}
				other = bindGrowthCostFixture(t, s, other, fixtureNow, time.Hour)
				candidateFresh, err = prepareOriginalVMMaintenanceCost(b, other, at)
				if err != nil {
					t.Fatal("changed priced workload fixture", err)
				}
			case "higher retained charge":
				candidateFresh.cost.RetainedMonthlyMicros++
			}
			if receipt, err := compareOriginalVMMaintenanceApprovedCost(candidateHistory, approval, candidateRunning, candidateRetained, candidateFresh, at); err == nil || receipt != nil {
				t.Fatal("unapproved cost admitted", fault)
			}
		})
	}
	var forgedRetained originalMaintenanceRetainedWire
	if json.Unmarshal(retained, &forgedRetained) != nil {
		t.Fatal("retained fixture")
	}
	forgedRetained.ExcludedCompute[0] = json.RawMessage(`{}`)
	forgedRaw, err := json.Marshal(forgedRetained)
	if err != nil {
		t.Fatal(err)
	}
	forgedReview := review
	forgedReview.Cost.RetainedForecastSHA256 = backupHash(forgedRaw)
	forgedReviewRaw, err := json.Marshal(forgedReview)
	if err != nil {
		t.Fatal(err)
	}
	forgedDigest, err := forgedReview.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	forgedApproval, err := control.PrepareVMMaintenanceApproval(forgedReviewRaw, forgedReview.OperationID, forgedReview.Account, forgedDigest, forgedReview.Environment, forgedReview.CreatedAt)
	if err != nil {
		t.Fatal("forged receipt fixture", err)
	}
	forgedHistory, err := readOriginalVMMaintenanceHistory(s.directory, forgedReviewRaw, time.Now().UTC())
	if err != nil {
		t.Fatal("forged history fixture", err)
	}
	if parsed, err := originalMaintenanceApprovedWorkload(forgedHistory, forgedApproval, running, forgedRaw, time.Now().UTC()); err == nil || parsed.running.Schema != "" {
		t.Fatal("approved but unpriced exclusion admitted")
	}
	c, sdk := testReadClient(t, "valid", 30*time.Second)
	if receipt, err := c.CompareOriginalVMMaintenanceCost(context.Background(), s.directory, control.DeploymentApproval{}, running, retained); err == nil || receipt != nil || len(commandLog(t, sdk)) != 0 {
		t.Fatal("invalid approval dispatched pricing SDK reads")
	}
	if _, err := (*ReadClient)(nil).CompareOriginalVMMaintenanceCost(context.Background(), s.directory, approval, running, retained); err == nil {
		t.Fatal("nil client admitted")
	}
}

func monthlyDocumentWorkload(t *testing.T, raw []byte) []byte {
	t.Helper()
	var monthly diskGrowthMonthlyWire
	if json.Unmarshal(raw, &monthly) != nil {
		t.Fatal("monthly fixture")
	}
	return monthly.Workload
}

// Synthetic current pricing isolates the consent ceilings from catalog parsing,
// which is covered by the production pricing reader's own tests.
func syntheticMaintenancePriceChange(t *testing.T, cost originalVMMaintenanceCost, runningDelta, retainedDelta int64) originalVMMaintenanceCost {
	t.Helper()
	var running originalMaintenanceRunningWire
	var retained originalMaintenanceRetainedWire
	var monthly diskGrowthMonthlyWire
	if json.Unmarshal(cost.running, &running) != nil || json.Unmarshal(cost.retained, &retained) != nil ||
		json.Unmarshal(running.ModeledMonthly, &monthly) != nil {
		t.Fatal("price fixture")
	}
	monthly.Components[0].Micros += runningDelta
	monthly.BaselineMicros += runningDelta
	monthly.TotalMicros += runningDelta
	var err error
	running.ModeledMonthly, err = json.Marshal(monthly)
	if err != nil {
		t.Fatal(err)
	}
	running.MonthlyMicros += runningDelta
	cost.running, err = json.Marshal(running)
	if err != nil {
		t.Fatal(err)
	}
	retained.RunningForecastSHA256 = backupHash(cost.running)
	retained.RunningMonthlyMicros += runningDelta
	retained.RetainedMonthlyMicros += retainedDelta
	retained.ExcludedComputeMicros = retained.RunningMonthlyMicros - retained.RetainedMonthlyMicros
	cost.retained, err = json.Marshal(retained)
	if err != nil {
		t.Fatal(err)
	}
	cost.cost.RunningMonthlyMicros = running.MonthlyMicros
	cost.cost.RetainedMonthlyMicros = retained.RetainedMonthlyMicros
	cost.cost.RunningForecastSHA256 = backupHash(cost.running)
	cost.cost.RetainedForecastSHA256 = backupHash(cost.retained)
	return cost
}
