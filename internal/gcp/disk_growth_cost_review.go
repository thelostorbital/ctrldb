// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"math"
	"time"
)

// These are private proposal receipts. They convey no mutation authority and
// cannot substitute for fresh execution repricing or complete workload coverage.
type diskGrowthIncrementWire struct {
	Schema, SourceSHA256, MonthlyForecastSHA256, ApplyOperationID, ProjectNumber, Currency string
	Month                                                                                  time.Time
	Seconds, CurrentDataGiB, NewDataGiB, IncrementMicros                                   int64
	Quote                                                                                  json.RawMessage
	ObservedAt, ValidUntil                                                                 time.Time
}

type diskGrowthCostReview struct {
	cost               provision.DiskGrowthCost
	current, increment []byte
}

func (v diskGrowthCostReview) CurrentJSON() []byte   { return bytes.Clone(v.current) }
func (v diskGrowthCostReview) IncrementJSON() []byte { return bytes.Clone(v.increment) }
func prepareDiskGrowthCostReview(source *diskGrowthSource, monthly diskGrowthMonthlyCost, currentGiB, newGiB int64, now time.Time) (diskGrowthCostReview, error) {
	fail := func() (diskGrowthCostReview, error) {
		return diskGrowthCostReview{}, catalogReadError(ReadFailureInvalid)
	}
	if source == nil || !source.unchanged() || !growthMonthlyRetainedCovered(source, monthly, now) || !growthMonthlySecretsCovered(source, monthly, now) || !growthMonthlyNATCovered(source, monthly, now) || !iamValidUTC(now) || !iamValidUTC(monthly.observedAt) || !iamValidUTC(monthly.validUntil) || now.Before(monthly.observedAt) || now.Sub(monthly.observedAt) > observation.MaxEvidenceLifetime || !now.Before(monthly.validUntil) || monthly.month.Location() != time.UTC || monthly.month.Day() != 1 || monthly.month.Hour() != 0 || monthly.month.Minute() != 0 || monthly.month.Second() != 0 || monthly.month.Nanosecond() != 0 {
		return fail()
	}
	end := monthly.month.AddDate(0, 1, 0)
	if now.Before(monthly.month) || !now.Before(end) || monthly.seconds != int64(end.Sub(monthly.month)/time.Second) || monthly.currentGiB != currentGiB || monthly.newGiB != newGiB || currentGiB < source.data.SizeGiB || newGiB <= currentGiB || newGiB > 65536 {
		return fail()
	}
	files, err := source.recordsJSON()
	if err != nil || monthly.sourceSHA != backupHash(files) || len(monthly.document) == 0 || monthly.documentSHA != backupHash(monthly.document) || !json.Valid(monthly.incrementDocument) {
		return fail()
	}
	// Check the immutable generated receipt against all amounts and bindings used
	// in the review, so an altered private value cannot silently change consent.
	var receipt struct {
		Schema, SourceSHA256, ApplyOperationID, ApplyApprovalSHA256, ProjectNumber, Currency string
		Month                                                                                time.Time
		CurrentDataGiB, NewDataGiB, BaselineMicros, IncrementMicros, TotalMicros             int64
		Increment                                                                            json.RawMessage
		ObservedAt, ValidUntil                                                               time.Time
	}
	if json.Unmarshal(monthly.document, &receipt) != nil || receipt.Schema != "DiskGrowthMonthlyCostV1" || receipt.SourceSHA256 != monthly.sourceSHA || receipt.ApplyOperationID != source.approval.Scope().OperationID || receipt.ApplyApprovalSHA256 != source.approval.Scope().EnvelopeSHA256 || receipt.ProjectNumber != source.number || receipt.Currency != "USD" || receipt.Month != monthly.month || receipt.CurrentDataGiB != currentGiB || receipt.NewDataGiB != newGiB || receipt.BaselineMicros != monthly.baselineMicros || receipt.IncrementMicros != monthly.incrementMicros || receipt.TotalMicros != monthly.totalMicros || receipt.ObservedAt != monthly.observedAt || receipt.ValidUntil != monthly.validUntil || !bytes.Equal(receipt.Increment, monthly.incrementDocument) {
		return fail()
	}
	if monthly.baselineMicros < 0 || monthly.incrementMicros <= 0 || monthly.baselineMicros > math.MaxInt64-monthly.incrementMicros || monthly.totalMicros != monthly.baselineMicros+monthly.incrementMicros {
		return fail()
	}
	policy, err := source.plan.Review(approvedAt(source.approval))
	if err != nil || policy.Validity != "current" || (policy.EnforceCostCeiling && monthly.totalMicros > policy.MonthlyCostCeilingMicros) {
		return fail()
	}
	until := monthly.validUntil
	for _, bound := range []time.Time{end, monthly.observedAt.Add(provision.DiskGrowthReviewValidity)} {
		if bound.Before(until) {
			until = bound
		}
	}
	if !now.Before(until) {
		return fail()
	}
	increment, err := json.Marshal(diskGrowthIncrementWire{"DiskGrowthIncrementForecastV1", monthly.sourceSHA, monthly.documentSHA, source.approval.Scope().OperationID, source.number, "USD", monthly.month, monthly.seconds, currentGiB, newGiB, monthly.incrementMicros, monthly.incrementDocument, monthly.observedAt, until})
	if err != nil || !source.unchanged() {
		return fail()
	}
	cost := provision.DiskGrowthCost{Currency: "USD", Month: monthly.month, Seconds: monthly.seconds, CurrentMonthlyMicros: monthly.baselineMicros, IncrementMonthlyMicros: monthly.incrementMicros, TotalMonthlyMicros: monthly.totalMicros, CurrentForecastSHA256: monthly.documentSHA, IncrementForecastSHA256: backupHash(increment), ObservedAt: monthly.observedAt, ValidUntil: until}
	return diskGrowthCostReview{cost, monthly.JSON(), increment}, nil
}
