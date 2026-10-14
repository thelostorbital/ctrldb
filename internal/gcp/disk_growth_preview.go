// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

var errGrowthPreview = errors.New("disk growth preview incomplete; preserve records and investigate missing or stale evidence")

type DiskGrowthPreviewOptions struct {
	Directory                                                            control.StateDirectory
	Account, Project, ApplyOperationID, RecoveryOperationID, OperationID string
	NewSizeGiB                                                           int64
	WorkloadJSON                                                         []byte
}

// DiskGrowthPreview contains inspectable consent documents only. Execution must
// obtain its own approval, ownership and fresh provider/guest admission.
type DiskGrowthPreview struct{ value diskGrowthReviewEvidence }

func (v DiskGrowthPreview) JSON() []byte                  { return v.value.JSON() }
func (v DiskGrowthPreview) EvidenceJSON() []byte          { return v.value.EvidenceJSON() }
func (v DiskGrowthPreview) CurrentForecastJSON() []byte   { return v.value.cost.CurrentJSON() }
func (v DiskGrowthPreview) IncrementForecastJSON() []byte { return v.value.cost.IncrementJSON() }

type growthWorkloadInput struct {
	Schema           string                `json:"schema"`
	Account          string                `json:"account"`
	Project          string                `json:"project"`
	ApplyOperationID string                `json:"applyOperationId"`
	Month            time.Time             `json:"month"`
	Workload         growthMonthlyWorkload `json:"workload"`
}

// Whitespace and object-key order are immaterial, but exact field spellings and
// every quantity (including explicit zero) must match the typed schema.
func parseGrowthWorkloadInput(raw []byte) (growthWorkloadInput, error) {
	fail := func() (growthWorkloadInput, error) { return growthWorkloadInput{}, errGrowthPreview }
	var input growthWorkloadInput
	if len(raw) == 0 || len(raw) > 128<<10 || decodeVersionJSON(raw, &input) != nil || input.Schema != "DiskGrowthWorkloadInputV1" || !accountPattern.MatchString(input.Account) || !runProjectPattern.MatchString(input.Project) || !growthOperationPattern.MatchString(input.ApplyOperationID) || !iamValidUTC(input.Month) {
		return fail()
	}
	canonical, err := json.Marshal(input)
	var original, encoded any
	if err != nil || decodeVersionJSON(raw, &original) != nil || decodeVersionJSON(canonical, &encoded) != nil {
		return fail()
	}
	left, err := json.Marshal(original)
	if err != nil {
		return fail()
	}
	right, err := json.Marshal(encoded)
	if err != nil || !bytes.Equal(left, right) {
		return fail()
	}
	return input, nil
}

type growthPreviewReads struct {
	monthly      func(context.Context) (diskGrowthMonthlyCost, error)
	protection   func(context.Context) (diskGrowthProtection, error)
	availability func(context.Context) (diskGrowthAvailability, error)
	capacity     func(context.Context) (HostDiskCapacityBinding, error)
}

func observeDiskGrowthPreview(ctx context.Context, b *diskGrowthBasis, operation string, newGiB int64, u growthMonthlyWorkload, month time.Time, clock func() time.Time, ttl time.Duration, read growthPreviewReads) (diskGrowthReviewEvidence, error) {
	fail := func() (diskGrowthReviewEvidence, error) { return diskGrowthReviewEvidence{}, errGrowthPreview }
	if ctx == nil || ctx.Err() != nil || b == nil || clock == nil || ttl <= 0 || read.monthly == nil || read.protection == nil || read.availability == nil || read.capacity == nil {
		return fail()
	}
	start := clock().UTC()
	if !b.current(start) || !growthOperationPattern.MatchString(operation) || operation == b.source.approval.Scope().OperationID || operation == b.recovery.review.OperationID || newGiB <= b.source.data.SizeGiB || newGiB > 65536 {
		return fail()
	}
	expected, err := checkGrowthMonthlyWorkload(b.source, u, month, start)
	if err != nil || expected.sourceSHA != b.sourceSHA {
		return fail()
	}
	until, last := start.Add(ttl), start
	ctx, cancel := context.WithTimeout(ctx, ttl)
	defer cancel()
	current := func(bound time.Time) bool {
		if bound.Before(until) {
			until = bound
		}
		now := clock().UTC()
		ok := ctx.Err() == nil && !now.Before(last) && now.Before(until) && b.current(now)
		last = now
		return ok
	}
	monthly, err := read.monthly(ctx)
	if err != nil || !current(monthly.validUntil) {
		return fail()
	}
	wire, _, ok := growthMonthlyWorkloadFromCost(b.source, monthly, last)
	if !ok || !bytes.Equal(wire.Workload, expected.JSON()) {
		return fail()
	}
	if _, err := prepareDiskGrowthCostReview(b.source, monthly, b.source.data.SizeGiB, newGiB, last); err != nil {
		return fail()
	}
	protection, err := read.protection(ctx)
	if err != nil || !current(protection.ValidUntil) {
		return fail()
	}
	availability, err := read.availability(ctx)
	if err != nil || !current(availability.ValidUntil) {
		return fail()
	}
	capacity, err := read.capacity(ctx)
	if err != nil || !current(capacity.Attachment().ValidUntil()) {
		return fail()
	}
	result, err := assembleDiskGrowthReview(b, operation, newGiB, capacity, availability, protection, monthly, last)
	if err != nil || !current(result.review.ValidUntil) {
		return fail()
	}
	return result, nil
}

// ReviewDiskGrowth performs only bounded reads. It neither persists an approval
// nor creates an operation journal, lock, provider resize or guest command.
func (c *ReadClient) ReviewDiskGrowth(ctx context.Context, o DiskGrowthPreviewOptions) (DiskGrowthPreview, error) {
	fail := func() (DiskGrowthPreview, error) { return DiskGrowthPreview{}, errGrowthPreview }
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !accountPattern.MatchString(o.Account) || !runProjectPattern.MatchString(o.Project) || !growthOperationPattern.MatchString(o.ApplyOperationID) || !growthOperationPattern.MatchString(o.RecoveryOperationID) || !growthOperationPattern.MatchString(o.OperationID) || o.OperationID == o.ApplyOperationID || o.OperationID == o.RecoveryOperationID || o.NewSizeGiB < 2 || o.NewSizeGiB > 65536 {
		return fail()
	}
	input, err := parseGrowthWorkloadInput(o.WorkloadJSON)
	if err != nil || input.Account != o.Account || input.Project != o.Project || input.ApplyOperationID != o.ApplyOperationID {
		return fail()
	}
	started := c.clock().UTC()
	ctx, cancel := context.WithTimeout(ctx, c.evidenceTTL)
	defer cancel()
	b, err := readDiskGrowthBasis(o.Directory, o.ApplyOperationID, o.RecoveryOperationID, started)
	if err != nil || b.source.inputs.Account != o.Account || b.source.inputs.Project != o.Project || o.NewSizeGiB <= b.source.data.SizeGiB {
		return fail()
	}
	if _, err := checkGrowthMonthlyWorkload(b.source, input.Workload, input.Month, started); err != nil {
		return fail()
	}
	runtime, err := c.sdkRuntime(ctx)
	if err != nil || ctx.Err() != nil || c.clock().UTC().Before(started) {
		return fail()
	}
	result, err := observeDiskGrowthPreview(ctx, b, o.OperationID, o.NewSizeGiB, input.Workload, input.Month, c.clock, c.evidenceTTL, growthPreviewReads{
		monthly: func(ctx context.Context) (diskGrowthMonthlyCost, error) {
			return c.readDiskGrowthMonthlyCost(ctx, b.source, input.Workload, b.source.data.SizeGiB, o.NewSizeGiB, input.Month)
		},
		protection: func(ctx context.Context) (diskGrowthProtection, error) {
			return c.readDiskGrowthProtection(ctx, b.source)
		},
		availability: func(ctx context.Context) (diskGrowthAvailability, error) {
			return c.readDiskGrowthAvailability(ctx, runtime, b.source, b.recovery)
		},
		capacity: func(ctx context.Context) (HostDiskCapacityBinding, error) {
			return c.ObserveHostDiskCapacity(ctx, b.source.host)
		},
	})
	finished := c.clock().UTC()
	if err != nil || ctx.Err() != nil || finished.Before(started) || !result.review.ValidAt(finished) || !b.current(finished) {
		return fail()
	}
	return DiskGrowthPreview{result}, nil
}
