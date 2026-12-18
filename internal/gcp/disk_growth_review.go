// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"strconv"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

type diskGrowthReviewEvidence struct {
	review             provision.DiskGrowthReview
	document, evidence []byte
	cost               diskGrowthCostReview
	evidenceUntil      time.Time
}

func (v diskGrowthReviewEvidence) JSON() []byte         { return bytes.Clone(v.document) }
func (v diskGrowthReviewEvidence) EvidenceJSON() []byte { return bytes.Clone(v.evidence) }

// This assembles consent, not execution authority. An already-expanded disk
// cannot use the original-volume path: a verified prior-growth chain must be
// supplied by the later chain-aware controller before that case can proceed.
func assembleDiskGrowthReview(b *diskGrowthBasis, operation string, newGiB int64, capacity HostDiskCapacityBinding, available diskGrowthAvailability, protection diskGrowthProtection, monthly diskGrowthMonthlyCost, now time.Time) (diskGrowthReviewEvidence, error) {
	fail := func() (diskGrowthReviewEvidence, error) { return diskGrowthReviewEvidence{}, errDiskGrowthSource }
	if !b.current(now) || !growthOperationPattern.MatchString(operation) {
		return fail()
	}
	s, r := b.source, b.recovery
	if operation == s.approval.Scope().OperationID || operation == r.review.OperationID || !capacity.Matches(s.host, s.boot, s.data, now) || s.host.Boot.Device != s.host.Boot.Name {
		return fail()
	}
	fresh := func(observed, until time.Time) bool {
		return iamValidUTC(observed) && iamValidUTC(until) && !observed.Before(s.completion.CompletedAt) && !now.Before(observed) && now.Before(until)
	}
	if available.SourceSHA256 != b.sourceSHA || available.RecoverySHA256 != r.digest || !fresh(available.ObservedAt, available.ValidUntil) || available.ValidUntil.After(r.validUntil) || len(available.Route.Files) == 0 || available.Route.Base != r.base || available.Route.Point != r.point || !storageSHA256Pattern.MatchString(available.Route.MetadataSHA256) {
		return fail()
	}
	bucket := available.Route.Bucket
	created, err := time.Parse(time.RFC3339Nano, bucket.CreatedAt)
	if err != nil || bucket.Name != r.bucket.Identity.Name || bucket.ProjectNumber != s.number || bucket.Generation != strconv.FormatInt(r.bucket.Generation, 10) || !created.Equal(r.bucket.TimeCreated) {
		return fail()
	}
	binding, err := backupConfigurationRequestBinding(b.protection)
	if err != nil || protection.SourceSHA256 != b.sourceSHA || protection.RequestSHA256 != binding || !fresh(protection.ObservedAt, protection.ValidUntil) || !protection.Access.MatchesConfiguration(b.protection, s.inputs.Account, now) || protection.ValidUntil.After(protection.Access.ValidUntil()) || protection.Access.ObservedAt().Before(protection.ObservedAt) {
		return fail()
	}
	cost, err := prepareDiskGrowthCostReview(s, monthly, capacity.Data().SizeGiB, newGiB, now)
	if err != nil || monthly.sourceSHA != b.sourceSHA {
		return fail()
	}
	original, err := s.plan.Review(approvedAt(s.approval))
	if err != nil {
		return fail()
	}
	until := now.Add(provision.DiskGrowthReviewValidity)
	// Consent retains the recovery limit. Transient provider observations,
	// including the inventories behind the cost quote, must be fresh here and
	// are freshly repeated during execution, which refuses costs above the
	// reviewed ones; their shorter lifetime bounds evidence, not the operator's
	// consent (owner decision, 5 Dec 2026).
	for _, bound := range []time.Time{r.validUntil} {
		if bound.Before(until) {
			until = bound
		}
	}
	evidenceUntil := until
	for _, bound := range []time.Time{capacity.Attachment().ValidUntil(), available.ValidUntil, protection.ValidUntil} {
		if bound.Before(evidenceUntil) {
			evidenceUntil = bound
		}
	}
	review := provision.DiskGrowthReview{
		Schema: "DiskGrowthReviewV1", Account: s.inputs.Account, Project: s.inputs.Project, ProjectNumber: s.number, Environment: original.Environment,
		ApplyOperationID: s.approval.Scope().OperationID, OperationID: operation, ApplyApprovalSHA256: s.approval.Scope().EnvelopeSHA256, ApplyApprovedAt: approvedAt(s.approval), ApplyPlan: s.plan.JSON(),
		Zone: s.host.Zone, Instance: growthReviewIdentity(s.host.Instance), BootDisk: growthReviewIdentity(s.host.Boot.ComputeIdentity), DataDisk: growthReviewIdentity(s.host.Data.ComputeIdentity),
		BootSizeGiB: s.boot.SizeGiB, BootType: s.boot.Type, DataType: s.data.Type, OldSizeGiB: capacity.Data().SizeGiB, NewSizeGiB: newGiB,
		DeviceName: s.volume.DeviceName, Stack: s.volume.Stack, MountPoint: s.volume.MountPoint, FilesystemUUID: s.volume.FilesystemUUID, OriginalVolumeSHA256: s.volumeHash,
		RecoveryOperationID: r.review.OperationID, RecoverySHA256: r.digest, Cost: cost.cost, Irreversible: true, RecurringCharge: true, CreatedAt: now, ValidUntil: until,
	}
	raw, err := json.Marshal(review)
	if err != nil {
		return fail()
	}
	checked, err := provision.ParseDiskGrowthReview(raw)
	if err != nil || !checked.ValidAt(now) {
		return fail()
	}
	availability, err := json.Marshal(available)
	if err != nil {
		return fail()
	}
	evidence, err := json.Marshal(struct {
		Schema, ReviewSHA256, SourceSHA256, RecoveryRecordsSHA256, AvailabilitySHA256, ProtectionSHA256, MonthlyCostSHA256 string
		Host                                                                                                               HostDiskTarget
		Boot, Data                                                                                                         HostDiskCapacity
		CapacityObservedAt, ObservedAt, ValidUntil                                                                         time.Time
	}{"DiskGrowthReviewEvidenceV1", backupHash(raw), b.sourceSHA, b.recoveryRecordsSHA, backupHash(availability), protection.Access.SHA256(), monthly.documentSHA, s.host, s.boot, capacity.Data(), capacity.Attachment().ObservedAt(), now, evidenceUntil})
	if err != nil || !b.current(now) {
		return fail()
	}
	return diskGrowthReviewEvidence{checked, raw, evidence, cost, evidenceUntil}, nil
}

// growthReviewIdentity is the reviewed identity of an original VM or disk. The
// review records creation times in UTC; Compute reports them with a Pacific
// offset (live attempt 156: the instance identity kept that offset, so every
// review failed its own validation). Review creation and execution admission
// both convert through here, so their exact comparison stays consistent.
func growthReviewIdentity(c ComputeIdentity) provision.DiskGrowthIdentity {
	c.CreatedAt = c.CreatedAt.UTC()
	return provision.DiskGrowthIdentity(c)
}
