// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
)

// diskGrowthPricingShape is a fresh machine-type observation. It cannot prove
// current VM/disk state, forecast workload, a price or spending approval.
type diskGrowthPricingShape struct {
	SourceSHA256           string
	Machine                observation.MachineType
	ObservedAt, ValidUntil time.Time
}
type growthPricingShapeReads struct {
	identity func(context.Context, commandContext) (commandContext, error)
	machines func(context.Context, commandContext) ([]observation.MachineType, error)
}

func (c *ReadClient) readDiskGrowthPricingShape(ctx context.Context, source *diskGrowthSource) (diskGrowthPricingShape, error) {
	if c == nil || c.boundary == nil {
		return diskGrowthPricingShape{}, catalogReadError(ReadFailureInvalid)
	}
	return observeGrowthPricingShape(ctx, source, c.clock, c.evidenceTTL, growthPricingShapeReads{
		identity: func(ctx context.Context, expected commandContext) (commandContext, error) {
			got, _, err := c.readIdentity(ctx, expected)
			return got, err
		},
		machines: c.readMachineTypes,
	})
}
func observeGrowthPricingShape(ctx context.Context, source *diskGrowthSource, clock func() time.Time, ttl time.Duration, read growthPricingShapeReads) (diskGrowthPricingShape, error) {
	fail := func() (diskGrowthPricingShape, error) {
		return diskGrowthPricingShape{}, catalogReadError(ReadFailureInvalid)
	}
	if ctx == nil || ctx.Err() != nil || source == nil || clock == nil || ttl <= 0 || read.identity == nil || read.machines == nil {
		return fail()
	}
	started := clock().UTC()
	until := started.Add(ttl)
	previous := started
	current := func() bool {
		now := clock().UTC()
		ok := ctx.Err() == nil && iamValidUTC(now) && !now.Before(previous) && !now.Before(source.completion.CompletedAt) && now.Before(until) && source.unchanged()
		previous = now
		return ok
	}
	if !iamValidUTC(started) || !current() {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, ttl)
	defer cancel()
	expected := commandContext{account: source.inputs.Account, project: source.inputs.Project, region: source.inputs.Region, zone: source.inputs.Zone}
	common, err := read.identity(ctx, expected)
	if err != nil || common.account != expected.account || common.project != expected.project || common.region != expected.region || common.zone != expected.zone || common.projectNumber != source.number || !current() {
		return fail()
	}
	var reviewed struct{ PricingShape observation.MachineType }
	if json.Unmarshal(source.plan.JSON(), &reviewed) != nil || reviewed.PricingShape.Name == "" {
		return fail()
	}
	var selected observation.MachineType
	for pass := 0; pass < 2; pass++ {
		machines, err := read.machines(ctx, common)
		if err != nil || !current() {
			return fail()
		}
		count := 0
		var got observation.MachineType
		for _, m := range machines {
			if m.Name != reviewed.PricingShape.Name {
				continue
			}
			count++
			if count > 1 {
				return fail()
			}
			if _, err := source.plan.DiskGrowthInfrastructureUsage(m, source.data.SizeGiB, source.data.SizeGiB+1, 60, approvedAt(source.approval)); err != nil {
				return fail()
			}
			got = m
		}
		if count != 1 || (pass > 0 && got != selected) {
			return fail()
		}
		selected = got
	}
	after, err := read.identity(ctx, expected)
	if err != nil || after != common || !current() {
		return fail()
	}
	files, err := json.Marshal(source.files)
	if err != nil || !current() {
		return fail()
	}
	return diskGrowthPricingShape{backupHash(files), selected, started, until}, nil
}
