// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

var errVMMaintenanceHistory = errors.New("VM maintenance requires unchanged original creation and verified recovery history")

// originalVMMaintenanceHistory binds one reviewed stop/restart to the completed
// first deployment and its signed, isolated base/PITR restore. This is a
// historical read only. Current instance state, service evidence, protected
// objects, pricing, permissions, approval and ownership must be checked again
// before any host or cloud effect. Later growth/maintenance lineage has a
// separate reader; it cannot be inferred from the original apply records.
type originalVMMaintenanceHistory struct {
	basis           *diskGrowthBasis
	review          provision.VMMaintenanceReview
	digest          string
	validatedReview [sha256.Size]byte
	validatedValue  provision.VMMaintenanceReview
}

// A preview must observe the provider before it can know either evidence hash
// in the final review. The all-zero fields exist only in this in-process,
// read-only draft. They are never approval or operation identifiers.
var originalMaintenancePreviewHash = strings.Repeat("0", 64)

func (h *originalVMMaintenanceHistory) observationDraft(now time.Time) (*originalVMMaintenanceHistory, bool) {
	if h == nil || !h.current(now) {
		return nil, false
	}
	draft := h.review
	draft.ServiceEvidenceSHA256 = originalMaintenancePreviewHash
	draft.ResourceObservationSHA256 = originalMaintenancePreviewHash
	digest, err := draft.SHA256()
	if err != nil {
		return nil, false
	}
	raw, err := json.Marshal(draft)
	if err != nil {
		return nil, false
	}
	result := &originalVMMaintenanceHistory{basis: h.basis, review: draft, digest: digest, validatedReview: sha256.Sum256(raw), validatedValue: cloneMaintenanceReview(draft)}
	return result, result.current(now)
}

func readOriginalVMMaintenanceHistory(directory control.StateDirectory, reviewRaw []byte, now time.Time) (*originalVMMaintenanceHistory, error) {
	fail := func() (*originalVMMaintenanceHistory, error) { return nil, errVMMaintenanceHistory }
	review, err := provision.ParseVMMaintenanceReview(reviewRaw)
	if err != nil || !review.ValidAt(now) || (review.Action != "stop" && review.Action != "restart") || review.PreviousKind != "provision" || review.PreviousOperationID != review.ApplyOperationID || review.PreviousGrowthOperationID != "" || review.PreviousGrowthSHA256 != "" {
		return fail()
	}
	basis, err := readDiskGrowthBasis(directory, review.ApplyOperationID, review.RecoveryOperationID, now)
	if err != nil || !basis.current(now) {
		return fail()
	}
	s, r := basis.source, basis.recovery
	op := s.approval.Scope().OperationID
	terminal := s.file("deployment-storage-admission-" + op + ".deployment-terminal-result.json")
	enrollment := s.file("deployment-host-enrollment-" + op + ".receipt.json")
	if len(terminal) == 0 || len(enrollment) == 0 ||
		review.Account != s.inputs.Account || review.Project != s.inputs.Project || review.ProjectNumber != s.number ||
		review.Environment != s.approval.Scope().Environment || review.Zone != s.host.Zone ||
		review.ApplyOperationID != op || review.ApplyApprovalSHA256 != s.approval.Scope().EnvelopeSHA256 ||
		!review.ApplyApprovedAt.Equal(approvedAt(s.approval)) || !bytes.Equal(review.ApplyPlan, s.plan.JSON()) ||
		review.PreviousCompletionSHA256 != backupHash(terminal) || review.EnrollmentSHA256 != backupHash(enrollment) ||
		review.RecoveryOperationID != r.review.OperationID || review.RecoverySHA256 != r.digest ||
		review.OriginalVolumeSHA256 != s.volumeHash || review.InstanceStatus != "RUNNING" ||
		!sameOriginalMaintenanceIdentity(review.Instance, s.host.Instance) ||
		!sameOriginalMaintenanceIdentity(review.BootDisk, s.host.Boot.ComputeIdentity) ||
		!sameOriginalMaintenanceIdentity(review.DataDisk, s.host.Data.ComputeIdentity) ||
		review.BootSizeGiB != s.boot.SizeGiB || review.BootType != s.boot.Type ||
		review.DataSizeGiB != s.data.SizeGiB || review.DataType != s.data.Type ||
		review.DeviceName != s.volume.DeviceName || review.Stack != s.volume.Stack ||
		review.MountPoint != s.volume.MountPoint || review.FilesystemUUID != s.volume.FilesystemUUID {
		return fail()
	}
	digest, err := review.SHA256()
	if err != nil || digest != backupHash(reviewRaw) || !basis.current(now) {
		return fail()
	}
	return &originalVMMaintenanceHistory{basis: basis, review: review, digest: digest, validatedReview: sha256.Sum256(reviewRaw), validatedValue: cloneMaintenanceReview(review)}, nil
}

func sameOriginalMaintenanceIdentity(review vmmaintenance.Identity, original ComputeIdentity) bool {
	return review.Name == original.Name && review.ID == original.ID && review.CreatedAt.Equal(original.CreatedAt)
}

func (h *originalVMMaintenanceHistory) current(now time.Time) bool {
	if h == nil || h.basis == nil || now.Location() != time.UTC || !h.basis.current(now) || now.Before(h.review.CreatedAt) || !now.Before(h.review.ValidUntil) {
		return false
	}
	// Both constructors fully validate before retaining a private value copy.
	// Compare values as well as the original digest: JSON alone normalizes
	// RawMessage whitespace and zero-offset time locations. Fresh journal and
	// time checks above still run on every use.
	return h.validatedReview != ([sha256.Size]byte{}) && sameMaintenanceReview(h.review, h.validatedValue) &&
		hex.EncodeToString(h.validatedReview[:]) == h.digest
}

func cloneMaintenanceReview(review provision.VMMaintenanceReview) provision.VMMaintenanceReview {
	// ApplyPlan is the review's only reference-valued field.
	review.ApplyPlan = bytes.Clone(review.ApplyPlan)
	return review
}

// sameMaintenanceReview compares every field without JSON normalization or runtime
// introspection. Exact time values and plan bytes preserve the validated seal.
func sameMaintenanceReview(a, b provision.VMMaintenanceReview) bool {
	return (a.ApplyPlan == nil) == (b.ApplyPlan == nil) &&
		bytes.Equal(a.ApplyPlan, b.ApplyPlan) &&
		a.Schema == b.Schema &&
		a.Action == b.Action &&
		a.Account == b.Account &&
		a.Project == b.Project &&
		a.ProjectNumber == b.ProjectNumber &&
		a.Environment == b.Environment &&
		a.OperationID == b.OperationID &&
		a.ApplyOperationID == b.ApplyOperationID &&
		a.ApplyApprovalSHA256 == b.ApplyApprovalSHA256 &&
		a.ApplyApprovedAt == b.ApplyApprovedAt && //nolint:staticcheck // Preserve exact location and monotonic data in the validated value.
		a.PreviousOperationID == b.PreviousOperationID &&
		a.PreviousKind == b.PreviousKind &&
		a.PreviousCompletionSHA256 == b.PreviousCompletionSHA256 &&
		a.PreviousGrowthOperationID == b.PreviousGrowthOperationID &&
		a.PreviousGrowthSHA256 == b.PreviousGrowthSHA256 &&
		a.Zone == b.Zone &&
		a.MachineType == b.MachineType &&
		a.Instance == b.Instance &&
		a.BootDisk == b.BootDisk &&
		a.DataDisk == b.DataDisk &&
		a.BootSizeGiB == b.BootSizeGiB &&
		a.BootType == b.BootType &&
		a.DataSizeGiB == b.DataSizeGiB &&
		a.DataType == b.DataType &&
		a.DeviceName == b.DeviceName &&
		a.Stack == b.Stack &&
		a.MountPoint == b.MountPoint &&
		a.FilesystemUUID == b.FilesystemUUID &&
		a.OriginalVolumeSHA256 == b.OriginalVolumeSHA256 &&
		a.InstanceStatus == b.InstanceStatus &&
		a.DeletionProtection == b.DeletionProtection &&
		a.BootDiskAutoDelete == b.BootDiskAutoDelete &&
		a.DataDiskAutoDelete == b.DataDiskAutoDelete &&
		a.EnrollmentSHA256 == b.EnrollmentSHA256 &&
		a.ServiceEvidenceSHA256 == b.ServiceEvidenceSHA256 &&
		a.ResourceObservationSHA256 == b.ResourceObservationSHA256 &&
		a.RecoveryOperationID == b.RecoveryOperationID &&
		a.RecoverySHA256 == b.RecoverySHA256 &&
		a.Cost == b.Cost &&
		a.DowntimeAcknowledged == b.DowntimeAcknowledged &&
		a.PITREnabled == b.PITREnabled &&
		a.PITRGapAcknowledged == b.PITRGapAcknowledged &&
		a.RecurringChargesAcknowledged == b.RecurringChargesAcknowledged &&
		a.ManualRecoveryOnFailure == b.ManualRecoveryOnFailure &&
		a.CreatedAt == b.CreatedAt && //nolint:staticcheck // Equal would hide a changed time location.
		a.ValidUntil == b.ValidUntil //nolint:staticcheck // Equal would hide a changed time location.
}
