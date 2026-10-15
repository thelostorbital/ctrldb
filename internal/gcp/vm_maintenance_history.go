// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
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
	basis  *diskGrowthBasis
	review provision.VMMaintenanceReview
	digest string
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
	result := &originalVMMaintenanceHistory{basis: h.basis, review: draft, digest: digest}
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
	terminal := s.files["deployment-storage-admission-"+op+".deployment-terminal-result.json"]
	enrollment := s.files["deployment-host-enrollment-"+op+".receipt.json"]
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
	return &originalVMMaintenanceHistory{basis: basis, review: review, digest: digest}, nil
}

func sameOriginalMaintenanceIdentity(review vmmaintenance.Identity, original ComputeIdentity) bool {
	return review.Name == original.Name && review.ID == original.ID && review.CreatedAt.Equal(original.CreatedAt)
}

func (h *originalVMMaintenanceHistory) current(now time.Time) bool {
	if h == nil || h.basis == nil || !h.basis.current(now) || !h.review.ValidAt(now) {
		return false
	}
	digest, err := h.review.SHA256()
	return err == nil && digest == h.digest
}
