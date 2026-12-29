// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

var errVMMaintenanceDraft = errors.New("original VM maintenance review draft requires current historical identity and modeled cost")

// prepareOriginalVMMaintenanceDraft fixes every reviewed field except the two
// evidence digests that can only be known after provider and host reads. It is
// internal read-only scaffolding, never a consent document or execution permit.
func prepareOriginalVMMaintenanceDraft(b *diskGrowthBasis, operation, action string, cost originalVMMaintenanceCost, now time.Time) (*originalVMMaintenanceHistory, error) {
	fail := func() (*originalVMMaintenanceHistory, error) { return nil, errVMMaintenanceDraft }
	if b == nil || !b.current(now) || !cost.current(b, now) || !growthOperationPattern.MatchString(operation) ||
		(action != "stop" && action != "restart") || operation == b.source.approval.Scope().OperationID || operation == b.recovery.review.OperationID {
		return fail()
	}
	s := b.source
	var plan struct{ Manifest json.RawMessage }
	if json.Unmarshal(s.plan.JSON(), &plan) != nil {
		return fail()
	}
	manifest, err := config.DecodeManifest(plan.Manifest)
	if err != nil {
		return fail()
	}
	configuration, err := config.ProvisioningConfigurationFromManifest(manifest)
	if err != nil {
		return fail()
	}
	backup, err := s.plan.DiskGrowthBackupPolicy(cost.cost.Month, approvedAt(s.approval))
	if err != nil {
		return fail()
	}
	// Consent lasts the review window, bounded by the recovery rehearsal and the
	// priced month, but not by the cost quote: the quote carries ten-minute
	// inventory observations, and execution re-reads current costs and refuses
	// any above the reviewed ones (owner decision, 5 Dec 2026).
	until := now.Add(provision.VMMaintenanceReviewValidity)
	for _, bound := range []time.Time{b.recovery.validUntil, cost.cost.Month.AddDate(0, 1, 0)} {
		if bound.Before(until) {
			until = bound
		}
	}
	if !now.Before(until) {
		return fail()
	}
	op := s.approval.Scope().OperationID
	identity := func(v ComputeIdentity) vmmaintenance.Identity {
		return vmmaintenance.Identity{Name: v.Name, ID: v.ID, CreatedAt: v.CreatedAt.UTC()} // Compute reports a Pacific offset; the review requires UTC (live attempt 156)
	}
	review := provision.VMMaintenanceReview{
		Schema: "VMMaintenanceReviewV1", Action: action,
		Account: s.inputs.Account, Project: s.inputs.Project, ProjectNumber: s.number, Environment: s.approval.Scope().Environment,
		OperationID: operation, ApplyOperationID: op, ApplyApprovalSHA256: s.approval.Scope().EnvelopeSHA256,
		ApplyApprovedAt: approvedAt(s.approval), ApplyPlan: s.plan.JSON(),
		PreviousOperationID: op, PreviousKind: "provision",
		PreviousCompletionSHA256: backupHash(s.file("deployment-storage-admission-" + op + ".deployment-terminal-result.json")),
		Zone:                     s.host.Zone, MachineType: configuration.MachineType(), Instance: identity(s.host.Instance),
		BootDisk: identity(s.host.Boot.ComputeIdentity), DataDisk: identity(s.host.Data.ComputeIdentity),
		BootSizeGiB: s.boot.SizeGiB, BootType: s.boot.Type, DataSizeGiB: s.data.SizeGiB, DataType: s.data.Type,
		DeviceName: s.volume.DeviceName, Stack: s.volume.Stack, MountPoint: s.volume.MountPoint, FilesystemUUID: s.volume.FilesystemUUID,
		OriginalVolumeSHA256: s.volumeHash, InstanceStatus: "RUNNING", DeletionProtection: true,
		EnrollmentSHA256:      backupHash(s.file("deployment-host-enrollment-" + op + ".receipt.json")),
		ServiceEvidenceSHA256: originalMaintenancePreviewHash, ResourceObservationSHA256: originalMaintenancePreviewHash,
		RecoveryOperationID: b.recovery.review.OperationID, RecoverySHA256: b.recovery.digest,
		Cost: cost.cost, DowntimeAcknowledged: true, PITREnabled: backup.PITREnabled, PITRGapAcknowledged: backup.PITREnabled,
		RecurringChargesAcknowledged: true, ManualRecoveryOnFailure: true, CreatedAt: now, ValidUntil: until,
	}
	raw, err := json.Marshal(review)
	if err != nil {
		return fail()
	}
	history, err := readOriginalVMMaintenanceHistory(s.directory, raw, now)
	if err != nil || !history.current(now) {
		return fail()
	}
	return history, nil
}
