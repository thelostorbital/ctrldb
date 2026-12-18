// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

var errVMMaintenanceCost = errors.New("VM maintenance modeled cost is missing fresh priced or observed workload")

// This is a priced scenario for the explicit monthly workload, not a claim that
// every future request is known. The retained scenario removes only CPU and
// memory for the original VM; all other modeled charges stay in the forecast.
type originalVMMaintenanceCost struct {
	cost              vmmaintenance.Cost
	running, retained []byte
	sourceSHA         string
}

type originalMaintenanceRunningWire struct {
	Schema, SourceSHA256, RecoverySHA256, ProjectNumber string
	Month                                               time.Time
	Seconds, DataGiB, MonthlyMicros                     int64
	CompleteWorkloadCoverage                            bool
	ModeledMonthly                                      json.RawMessage
	ObservedAt, ValidUntil                              time.Time
}

type originalMaintenanceRetainedWire struct {
	Schema, SourceSHA256, RunningForecastSHA256, ProjectNumber                  string
	Month                                                                       time.Time
	Seconds, RunningMonthlyMicros, ExcludedComputeMicros, RetainedMonthlyMicros int64
	CompleteWorkloadCoverage                                                    bool
	ExcludedCompute                                                             []json.RawMessage
	ObservedAt, ValidUntil                                                      time.Time
}

func (v originalVMMaintenanceCost) RunningJSON() []byte  { return bytes.Clone(v.running) }
func (v originalVMMaintenanceCost) RetainedJSON() []byte { return bytes.Clone(v.retained) }

func (v originalVMMaintenanceCost) current(b *diskGrowthBasis, now time.Time) bool {
	if b == nil || !b.current(now) || v.sourceSHA != b.sourceSHA || len(v.running) == 0 || len(v.retained) == 0 ||
		backupHash(v.running) != v.cost.RunningForecastSHA256 || backupHash(v.retained) != v.cost.RetainedForecastSHA256 ||
		now.Before(v.cost.ObservedAt) || !now.Before(v.cost.ValidUntil) || v.cost.Currency != "USD" ||
		v.cost.RetainedMonthlyMicros < 0 || v.cost.RetainedMonthlyMicros > v.cost.RunningMonthlyMicros {
		return false
	}
	var running originalMaintenanceRunningWire
	var retained originalMaintenanceRetainedWire
	if decodeVersionJSON(v.running, &running) != nil || decodeVersionJSON(v.retained, &retained) != nil {
		return false
	}
	canonicalRunning, err := json.Marshal(running)
	if err != nil || !bytes.Equal(canonicalRunning, v.running) {
		return false
	}
	canonicalRetained, err := json.Marshal(retained)
	return err == nil && bytes.Equal(canonicalRetained, v.retained) &&
		running.Schema == "OriginalVMMaintenanceRunningForecastV1" && retained.Schema == "OriginalVMMaintenanceRetainedForecastV1" &&
		running.SourceSHA256 == b.sourceSHA && retained.SourceSHA256 == b.sourceSHA &&
		running.RecoverySHA256 == b.recovery.digest && running.ProjectNumber == b.source.number && retained.ProjectNumber == b.source.number &&
		running.Month.Equal(v.cost.Month) && retained.Month.Equal(v.cost.Month) &&
		running.Seconds == v.cost.Seconds && retained.Seconds == v.cost.Seconds && running.DataGiB == b.source.data.SizeGiB &&
		running.MonthlyMicros == v.cost.RunningMonthlyMicros && retained.RunningMonthlyMicros == v.cost.RunningMonthlyMicros &&
		retained.RetainedMonthlyMicros == v.cost.RetainedMonthlyMicros && retained.ExcludedComputeMicros > 0 &&
		retained.RetainedMonthlyMicros == retained.RunningMonthlyMicros-retained.ExcludedComputeMicros &&
		retained.RunningForecastSHA256 == v.cost.RunningForecastSHA256 &&
		!running.CompleteWorkloadCoverage && !retained.CompleteWorkloadCoverage &&
		len(running.ModeledMonthly) > 0 && len(retained.ExcludedCompute) == 2 &&
		running.ObservedAt.Equal(v.cost.ObservedAt) && retained.ObservedAt.Equal(v.cost.ObservedAt) &&
		running.ValidUntil.Equal(v.cost.ValidUntil) && retained.ValidUntil.Equal(v.cost.ValidUntil)
}

func prepareOriginalVMMaintenanceCost(b *diskGrowthBasis, monthly diskGrowthMonthlyCost, now time.Time) (originalVMMaintenanceCost, error) {
	fail := func() (originalVMMaintenanceCost, error) { return originalVMMaintenanceCost{}, errVMMaintenanceCost }
	if b == nil || !b.current(now) || !iamValidUTC(now) || b.source.data.SizeGiB >= 65536 ||
		monthly.sourceSHA != b.sourceSHA ||
		monthly.currentGiB != b.source.data.SizeGiB || monthly.newGiB != monthly.currentGiB+1 ||
		!iamValidUTC(monthly.observedAt) || now.Before(monthly.observedAt) || now.Sub(monthly.observedAt) > observation.MaxEvidenceLifetime ||
		!now.Before(monthly.validUntil) || monthly.baselineMicros < 0 || monthly.incrementMicros <= 0 ||
		monthly.baselineMicros > math.MaxInt64-monthly.incrementMicros || monthly.totalMicros != monthly.baselineMicros+monthly.incrementMicros {
		return fail()
	}
	// All three inventories cover the same immutable priced workload. Decode
	// and validate it once; each inventory still performs its own fresh source,
	// observed coverage, receipt binding and lifetime checks.
	wire, workload, ok := growthMonthlyWorkloadFromCost(b.source, monthly, now)
	if !ok || !monthly.retainedCovered(b.source, wire, workload, now) ||
		!monthly.secretsCovered(b.source, wire, workload, now) || !monthly.natCovered(b.source, wire, workload, now) ||
		wire.Schema != "DiskGrowthMonthlyCostV1" || wire.CompleteWorkloadCoverage ||
		wire.SourceSHA256 != b.sourceSHA || wire.CurrentDataGiB != monthly.currentGiB || wire.NewDataGiB != monthly.newGiB ||
		wire.BaselineMicros != monthly.baselineMicros || wire.IncrementMicros != monthly.incrementMicros ||
		wire.TotalMicros != monthly.totalMicros || len(wire.Components) != 11 {
		return fail()
	}
	var subtotal int64
	for i, name := range []string{"computeAndDisks", "storage", "backupCopy", "premiumInternet", "restoreCapacity", "protectionServices", "monitoring", "auditArchive", "networkLogs", "computeTransfer", "publicNAT"} {
		component := wire.Components[i]
		if component.Name != name || component.Micros < 0 || subtotal > math.MaxInt64-component.Micros || !now.Before(component.ValidUntil) {
			return fail()
		}
		subtotal += component.Micros
	}
	if subtotal != monthly.baselineMicros {
		return fail()
	}
	var infra struct {
		Schema, SourceSHA256, ProjectNumber string
		CurrentMicros                       int64
		Shape                               diskGrowthPricingShape
		Current                             []struct {
			ResourceID string
			Receipt    json.RawMessage
		}
	}
	var fields map[string]json.RawMessage
	if decodeVersionJSON(wire.Components[0].Receipt, &fields) != nil || json.Unmarshal(wire.Components[0].Receipt, &infra) != nil ||
		infra.Schema != "DiskGrowthInfrastructureCostV1" ||
		infra.SourceSHA256 != b.sourceSHA || infra.ProjectNumber != b.source.number || infra.Shape.SourceSHA256 != b.sourceSHA ||
		infra.CurrentMicros != wire.Components[0].Micros || len(infra.Current) != 4 || len(monthly.infrastructure) != 4 ||
		!iamValidUTC(infra.Shape.ObservedAt) || now.Before(infra.Shape.ObservedAt) || !now.Before(infra.Shape.ValidUntil) {
		return fail()
	}
	usage, err := b.source.plan.DiskGrowthInfrastructureUsage(infra.Shape.Machine, monthly.currentGiB, monthly.newGiB, monthly.seconds, approvedAt(b.source.approval))
	if err != nil || len(usage.Current) != 4 {
		return fail()
	}
	var computeMicros, infrastructureMicros int64
	computeReceipts := make([]json.RawMessage, 0, 2)
	for i, item := range infra.Current {
		fields = nil
		var receipt struct {
			Schema       string
			Usage        pricing.InfrastructureUsage
			AmountMicros int64
		}
		if decodeVersionJSON(item.Receipt, &fields) != nil || json.Unmarshal(item.Receipt, &receipt) != nil ||
			receipt.Schema != "ctrldb.ctrlboard.dev/infrastructure-component-cost/v1" ||
			item.ResourceID != usage.Current[i].ResourceID || receipt.Usage != usage.Current[i].Usage || receipt.AmountMicros < 0 ||
			!bytes.Equal(item.Receipt, monthly.infrastructure[i].JSON()) || !monthly.infrastructure[i].FreshAt(now) ||
			infrastructureMicros > math.MaxInt64-receipt.AmountMicros {
			return fail()
		}
		amount, err := monthly.infrastructure[i].Micros(now)
		if err != nil || amount != receipt.AmountMicros {
			return fail()
		}
		infrastructureMicros += receipt.AmountMicros
		if i < 2 {
			if item.ResourceID != "instance" || computeMicros > math.MaxInt64-receipt.AmountMicros {
				return fail()
			}
			computeMicros += receipt.AmountMicros
			computeReceipts = append(computeReceipts, bytes.Clone(item.Receipt))
		}
	}
	if computeMicros <= 0 || infrastructureMicros != infra.CurrentMicros || computeMicros > monthly.baselineMicros {
		return fail()
	}
	until := monthly.validUntil
	for _, bound := range []time.Time{monthly.observedAt.Add(provision.VMMaintenanceReviewValidity), monthly.month.AddDate(0, 1, 0)} {
		if bound.Before(until) {
			until = bound
		}
	}
	if !now.Before(until) || monthly.seconds != int64(monthly.month.AddDate(0, 1, 0).Sub(monthly.month)/time.Second) {
		return fail()
	}
	running, err := json.Marshal(originalMaintenanceRunningWire{"OriginalVMMaintenanceRunningForecastV1", b.sourceSHA, b.recovery.digest, b.source.number,
		monthly.month, monthly.seconds, monthly.currentGiB, monthly.baselineMicros, false, monthly.JSON(), monthly.observedAt, until})
	if err != nil {
		return fail()
	}
	retainedMicros := monthly.baselineMicros - computeMicros
	retained, err := json.Marshal(originalMaintenanceRetainedWire{"OriginalVMMaintenanceRetainedForecastV1", b.sourceSHA, backupHash(running), b.source.number,
		monthly.month, monthly.seconds, monthly.baselineMicros, computeMicros, retainedMicros,
		false, computeReceipts, monthly.observedAt, until})
	if err != nil {
		return fail()
	}
	cost := vmmaintenance.Cost{Currency: "USD", Month: monthly.month, Seconds: monthly.seconds,
		RunningMonthlyMicros: monthly.baselineMicros, RetainedMonthlyMicros: retainedMicros,
		RunningForecastSHA256: backupHash(running), RetainedForecastSHA256: backupHash(retained),
		ObservedAt: monthly.observedAt, ValidUntil: until}
	result := originalVMMaintenanceCost{cost, running, retained, b.sourceSHA}
	if !result.current(b, now) {
		return fail()
	}
	return result, nil
}

// This read path retains the disk-growth model's explicit one-GiB increment
// solely to obtain its priced current baseline. The increment is omitted from
// both maintenance scenarios; no disk growth is requested or authorized here.
func (c *ReadClient) readOriginalVMMaintenanceCost(ctx context.Context, b *diskGrowthBasis, workload growthMonthlyWorkload, month time.Time) (originalVMMaintenanceCost, error) {
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil ||
		b == nil || !b.current(c.clock().UTC()) || b.source.data.SizeGiB >= 65536 {
		return originalVMMaintenanceCost{}, errVMMaintenanceCost
	}
	monthly, err := c.readDiskGrowthMonthlyCost(ctx, b.source, workload, b.source.data.SizeGiB, b.source.data.SizeGiB+1, month)
	if err != nil || ctx.Err() != nil {
		return originalVMMaintenanceCost{}, errVMMaintenanceCost
	}
	return prepareOriginalVMMaintenanceCost(b, monthly, c.clock().UTC())
}
