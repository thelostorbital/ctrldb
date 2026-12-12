// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// Consent is not provenance. Match every historical identity before making
// provider reads. Subsequent growth requires its verified chain, still pending.
func (b *diskGrowthBasis) matchesApproval(a control.DeploymentApproval, now time.Time) bool {
	if !b.current(now) || !a.ValidAt(now) {
		return false
	}
	r, err := a.ReviewedDiskGrowth()
	if err != nil {
		return false
	}
	s := b.source
	p, err := s.plan.Review(approvedAt(s.approval))
	return err == nil && r.Account == s.inputs.Account && r.Project == s.inputs.Project && r.ProjectNumber == s.number && r.Environment == p.Environment &&
		r.ApplyOperationID == s.approval.Scope().OperationID && r.ApplyApprovalSHA256 == s.approval.Scope().EnvelopeSHA256 && r.ApplyApprovedAt.Equal(approvedAt(s.approval)) && bytes.Equal(r.ApplyPlan, s.plan.JSON()) &&
		r.Zone == s.host.Zone && r.Instance == provision.DiskGrowthIdentity(s.host.Instance) && r.BootDisk == provision.DiskGrowthIdentity(s.host.Boot.ComputeIdentity) && r.DataDisk == provision.DiskGrowthIdentity(s.host.Data.ComputeIdentity) &&
		r.BootSizeGiB == s.boot.SizeGiB && r.BootType == s.boot.Type && r.DataType == s.data.Type && r.OldSizeGiB == s.data.SizeGiB && r.PreviousGrowthOperationID == "" && r.PreviousGrowthSHA256 == "" &&
		r.DeviceName == s.volume.DeviceName && r.Stack == s.volume.Stack && r.MountPoint == s.volume.MountPoint && r.FilesystemUUID == s.volume.FilesystemUUID && r.OriginalVolumeSHA256 == s.volumeHash &&
		r.RecoveryOperationID == b.recovery.review.OperationID && r.RecoverySHA256 == b.recovery.digest && !r.CreatedAt.Before(s.completion.CompletedAt) && !r.CreatedAt.Before(b.recovery.verifiedAt)
}

type diskGrowthCloudAdmission struct {
	document                                   []byte
	approvalSHA, sourceSHA, recoveryRecordsSHA string
	observedAt, validUntil                     time.Time
}

func (v diskGrowthCloudAdmission) JSON() []byte        { return bytes.Clone(v.document) }
func (v diskGrowthCloudAdmission) observed() time.Time { return v.observedAt }
func (v diskGrowthCloudAdmission) expires() time.Time  { return v.validUntil }
func (v diskGrowthCloudAdmission) matches(b *diskGrowthBasis, a control.DeploymentApproval, now time.Time) bool {
	return b.matchesApproval(a, now) && len(v.document) > 0 && v.approvalSHA == a.Scope().EnvelopeSHA256 && v.sourceSHA == b.sourceSHA && v.recoveryRecordsSHA == b.recoveryRecordsSHA && !now.Before(v.observedAt) && now.Before(v.validUntil)
}

func approvedGrowthWorkload(b *diskGrowthBasis, a control.DeploymentApproval, monthly, increment []byte, now time.Time) (growthWorkloadInput, error) {
	fail := func() (growthWorkloadInput, error) { return growthWorkloadInput{}, errDiskResize }
	if !b.matchesApproval(a, now) || len(monthly) == 0 || len(monthly) > control.MaxEnvelopeBytes || len(increment) == 0 || len(increment) > control.MaxEnvelopeBytes {
		return fail()
	}
	r, err := a.ReviewedDiskGrowth()
	if err != nil || backupHash(monthly) != r.Cost.CurrentForecastSHA256 || backupHash(increment) != r.Cost.IncrementForecastSHA256 {
		return fail()
	}
	var wire diskGrowthMonthlyWire
	var workload struct{ Workload growthMonthlyWorkload }
	if decodeVersionJSON(monthly, &wire) != nil || json.Unmarshal(wire.Workload, &workload) != nil {
		return fail()
	}
	canonical, err := json.Marshal(wire)
	if err != nil || !bytes.Equal(canonical, monthly) || wire.Schema != "DiskGrowthMonthlyCostV1" || wire.SourceSHA256 != b.sourceSHA || wire.Month != r.Cost.Month || wire.CurrentDataGiB != r.OldSizeGiB || wire.NewDataGiB != r.NewSizeGiB {
		return fail()
	}
	checked, err := checkGrowthMonthlyWorkload(b.source, workload.Workload, wire.Month, now)
	if err != nil || !bytes.Equal(checked.JSON(), wire.Workload) {
		return fail()
	}
	return growthWorkloadInput{"DiskGrowthWorkloadInputV1", r.Account, r.Project, r.ApplyOperationID, wire.Month, workload.Workload}, nil
}

// This combines cloud observations only. The execution gate adds live guest
// inspection, and the resize journal enforces continuous ownership and final
// capacity checks. Forecast assumptions do not guarantee future bills.
func observeDiskGrowthCloudAdmission(ctx context.Context, b *diskGrowthBasis, a control.DeploymentApproval, savedMonthly, savedIncrement []byte, clock func() time.Time, ttl time.Duration, read growthPreviewReads, permission func(context.Context) (diskGrowthPermission, error)) (diskGrowthCloudAdmission, error) {
	fail := func(stage string) (diskGrowthCloudAdmission, error) {
		return diskGrowthCloudAdmission{}, refusalError{errDiskResize, stage}
	}
	if ctx == nil || ctx.Err() != nil || clock == nil || ttl <= 0 || ttl > observation.MaxEvidenceLifetime || permission == nil || read.monthly == nil || read.protection == nil || read.availability == nil || read.capacity == nil {
		return fail("inputs")
	}
	started := clock().UTC()
	input, err := approvedGrowthWorkload(b, a, savedMonthly, savedIncrement, started)
	if err != nil {
		return fail("approved workload")
	}
	r, err := a.ReviewedDiskGrowth()
	if err != nil {
		return fail("approved review")
	}
	until := started.Add(ttl)
	if a.ValidUntil().Before(until) {
		until = a.ValidUntil()
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	var monthly diskGrowthMonthlyCost
	monthlyRead := read.monthly
	read.monthly = func(ctx context.Context) (diskGrowthMonthlyCost, error) {
		got, err := monthlyRead(ctx)
		if got.observedAt.Before(started) {
			return diskGrowthMonthlyCost{}, errDiskResize
		}
		monthly = got
		return got, err
	}
	protectionRead, availabilityRead, capacityRead := read.protection, read.availability, read.capacity
	read.protection = func(ctx context.Context) (diskGrowthProtection, error) {
		got, err := protectionRead(ctx)
		if got.ObservedAt.Before(started) {
			return diskGrowthProtection{}, errDiskResize
		}
		return got, err
	}
	read.availability = func(ctx context.Context) (diskGrowthAvailability, error) {
		got, err := availabilityRead(ctx)
		if got.ObservedAt.Before(started) {
			return diskGrowthAvailability{}, errDiskResize
		}
		return got, err
	}
	read.capacity = func(ctx context.Context) (HostDiskCapacityBinding, error) {
		got, err := capacityRead(ctx)
		if got.Attachment().ObservedAt().Before(started) {
			return HostDiskCapacityBinding{}, errDiskResize
		}
		return got, err
	}
	fresh, err := observeDiskGrowthPreview(ctx, b, r.OperationID, r.NewSizeGiB, input.Workload, input.Month, clock, until.Sub(started), read)
	now := clock().UTC()
	if err != nil || ctx.Err() != nil || now.Before(started) || !now.Before(until) || !b.matchesApproval(a, now) || !fresh.review.ValidAt(now) {
		return fail("fresh preview")
	}
	// Only fresh price/evidence timestamps may differ from the approved review.
	// The separate price comparison below enforces assumptions and all ceilings.
	expected := fresh.review
	expected.Cost, expected.CreatedAt, expected.ValidUntil = r.Cost, r.CreatedAt, r.ValidUntil
	left, _ := json.Marshal(expected)
	right, _ := json.Marshal(r)
	if !bytes.Equal(left, right) {
		return fail("review drift")
	}
	comparison, err := compareDiskGrowthApprovedCost(b.source, a, savedMonthly, savedIncrement, monthly, now)
	if err != nil {
		return fail("cost comparison")
	}
	if fresh.evidenceUntil.Before(until) {
		until = fresh.evidenceUntil
	}
	permitted, err := permission(ctx)
	finished := clock().UTC()
	switch {
	case err != nil:
		return fail(refusalStage("permission evidence > read", err))
	case ctx.Err() != nil || finished.Before(now) || !finished.Before(until):
		return fail("permission evidence > preview evidence expired")
	case !permitted.matches(a, finished) || permitted.observedAt.Before(started) || !b.matchesApproval(a, finished):
		return fail("permission evidence > mismatch")
	}
	if permitted.validUntil.Before(until) {
		until = permitted.validUntil
	}
	raw, err := json.Marshal(struct {
		Schema, ApprovalSHA256, SourceSHA256, RecoveryRecordsSHA256, ExecutionAdmission string
		ReviewEvidence, CostComparison, Permission                                      json.RawMessage
		ObservedAt, CompletedAt, ValidUntil                                             time.Time
	}{"DiskGrowthCloudAdmissionV1", a.Scope().EnvelopeSHA256, b.sourceSHA, b.recoveryRecordsSHA, "not-established", fresh.EvidenceJSON(), comparison, permitted.JSON(), started, finished, until})
	final := clock().UTC()
	if err != nil || ctx.Err() != nil || final.Before(finished) || !final.Before(until) || !b.matchesApproval(a, final) {
		return fail("admission record")
	}
	return diskGrowthCloudAdmission{raw, a.Scope().EnvelopeSHA256, b.sourceSHA, b.recoveryRecordsSHA, started, until}, nil
}

func (c *ReadClient) readDiskGrowthCloudAdmission(ctx context.Context, b *diskGrowthBasis, a control.DeploymentApproval, monthly, increment []byte) (diskGrowthCloudAdmission, error) {
	fail := func() (diskGrowthCloudAdmission, error) { return diskGrowthCloudAdmission{}, errDiskResize }
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	input, err := approvedGrowthWorkload(b, a, monthly, increment, c.clock().UTC())
	if err != nil {
		return fail()
	}
	r, err := a.ReviewedDiskGrowth()
	if err != nil {
		return fail()
	}
	return observeDiskGrowthCloudAdmission(ctx, b, a, monthly, increment, c.clock, c.evidenceTTL, growthPreviewReads{
		monthly: func(ctx context.Context) (diskGrowthMonthlyCost, error) {
			return c.readDiskGrowthMonthlyCost(ctx, b.source, input.Workload, r.OldSizeGiB, r.NewSizeGiB, input.Month)
		},
		protection: func(ctx context.Context) (diskGrowthProtection, error) {
			return c.readDiskGrowthProtection(ctx, b.source)
		},
		availability: func(ctx context.Context) (diskGrowthAvailability, error) {
			return c.readDiskGrowthAvailability(ctx, b.source, b.recovery)
		},
		capacity: func(ctx context.Context) (HostDiskCapacityBinding, error) {
			return c.ObserveHostDiskCapacity(ctx, b.source.host)
		},
	}, func(ctx context.Context) (diskGrowthPermission, error) { return c.readDiskGrowthPermission(ctx, a) })
}
