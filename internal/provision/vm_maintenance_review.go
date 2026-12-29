// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostvolume"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

const VMMaintenanceReviewValidity = vmmaintenance.ReviewValidity

// VMMaintenanceReview is the shared wire proposal with full controller-side
// validation of the embedded provisioning plan and reviewed lifecycle semantics.
type VMMaintenanceReview vmmaintenance.Review
type VMMaintenanceCost = vmmaintenance.Cost

func ParseVMMaintenanceReview(raw []byte) (VMMaintenanceReview, error) {
	fail := func() (VMMaintenanceReview, error) {
		return VMMaintenanceReview{}, rejected("VM maintenance review invalid or noncanonical")
	}
	wire, err := vmmaintenance.Parse(raw)
	r := VMMaintenanceReview(wire)
	if err != nil || r.validate() != nil {
		return fail()
	}
	return r, nil
}

func (r VMMaintenanceReview) validate() error {
	fail := func() error { return rejected("VM maintenance review binding invalid") }
	if r.Schema != "VMMaintenanceReviewV1" || !teardownProjectNum.MatchString(r.ProjectNumber) || !r.DeletionProtection || r.BootDiskAutoDelete || r.DataDiskAutoDelete || !r.DowntimeAcknowledged || r.PITRGapAcknowledged != r.PITREnabled || !r.RecurringChargesAcknowledged || !r.ManualRecoveryOnFailure {
		return fail()
	}
	if !growthUTC(r.ApplyApprovedAt) || !growthUTC(r.CreatedAt) || !growthUTC(r.ValidUntil) || !r.ApplyApprovedAt.Before(r.CreatedAt) || !r.CreatedAt.Before(r.ValidUntil) || r.ValidUntil.Sub(r.CreatedAt) > VMMaintenanceReviewValidity {
		return fail()
	}
	for _, op := range []string{r.OperationID, r.ApplyOperationID, r.PreviousOperationID, r.RecoveryOperationID} {
		if !teardownOperationID.MatchString(op) {
			return fail()
		}
	}
	if r.OperationID == r.ApplyOperationID || r.OperationID == r.PreviousOperationID || r.OperationID == r.RecoveryOperationID || r.RecoveryOperationID == r.ApplyOperationID || r.RecoveryOperationID == r.PreviousOperationID {
		return fail()
	}
	for _, hash := range []string{r.ApplyApprovalSHA256, r.PreviousCompletionSHA256, r.OriginalVolumeSHA256, r.EnrollmentSHA256, r.ServiceEvidenceSHA256, r.ResourceObservationSHA256, r.RecoverySHA256} {
		if !teardownSHA256.MatchString(hash) {
			return fail()
		}
	}
	switch r.Action {
	case "stop", "restart":
		if r.InstanceStatus != "RUNNING" || r.PreviousKind == "vm-stop" {
			return fail()
		}
	case "start":
		if r.InstanceStatus != "TERMINATED" || r.PreviousKind != "vm-stop" {
			return fail()
		}
	default:
		return fail()
	}
	switch r.PreviousKind {
	case "provision":
		if r.PreviousOperationID != r.ApplyOperationID {
			return fail()
		}
	case "disk-growth", "vm-stop", "vm-start", "vm-restart":
		if r.PreviousOperationID == r.ApplyOperationID {
			return fail()
		}
	default:
		return fail()
	}
	p, err := Parse(r.ApplyPlan)
	if err != nil {
		return fail()
	}
	review, err := p.Review(r.ApplyApprovedAt)
	if err != nil || review.Validity != "current" || review.Account != r.Account || review.Project != r.Project || review.Environment != r.Environment {
		return fail()
	}
	c, err := sourceConfiguration(p)
	if err != nil || r.Zone != c.Zone() || r.MachineType != c.MachineType() || r.Instance.Name != c.Instance() || r.BootDisk.Name != c.Instance()+"-boot" || r.DataDisk.Name != c.DataDisk() {
		return fail()
	}
	for _, id := range []DiskGrowthIdentity{r.Instance, r.BootDisk, r.DataDisk} {
		n, err := strconv.ParseUint(id.ID, 10, 64)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != id.ID || !growthUTC(id.CreatedAt) || id.CreatedAt.Before(r.ApplyApprovedAt) || id.CreatedAt.After(r.CreatedAt) {
			return fail()
		}
	}
	if r.BootDisk.ID == r.DataDisk.ID || r.BootDisk.Name == r.DataDisk.Name {
		return fail()
	}
	var manifest struct {
		Spec struct {
			PBM struct {
				PITR struct {
					Enabled bool  `json:"enabled"`
					Span    int64 `json:"oplogSpanMin"`
				} `json:"pitr"`
			} `json:"pbm"`
			Host struct {
				Stack string `json:"stackDir"`
				Boot  struct {
					Size int64  `json:"sizeGiB"`
					Type string `json:"type"`
				} `json:"bootDisk"`
				Data struct {
					Type   string `json:"type"`
					Device string `json:"deviceName"`
					Mount  string `json:"mount"`
				} `json:"dataDisk"`
			} `json:"host"`
		} `json:"spec"`
	}
	if json.Unmarshal(c.Manifest().JSON(), &manifest) != nil {
		return fail()
	}
	h := manifest.Spec.Host
	if r.PITREnabled != manifest.Spec.PBM.PITR.Enabled {
		return fail()
	}
	// A restart completes only after PBM stores one new chunk, one span after
	// PITR resumes; a longer span cannot fit the restart's time limit.
	if r.Action == "restart" && r.PITREnabled && !vmmaintenance.SupportsRestartPITRSpan(manifest.Spec.PBM.PITR.Span) {
		return fail()
	}
	if r.BootSizeGiB != h.Boot.Size || r.BootType != h.Boot.Type || r.DataType != h.Data.Type || r.DeviceName != h.Data.Device || r.Stack != h.Stack || r.MountPoint != h.Data.Mount || !hostvolume.ValidUUID(r.FilesystemUUID) || r.DataSizeGiB < c.DataDiskGiB() || r.DataSizeGiB > 65536 {
		return fail()
	}
	if r.DataSizeGiB == c.DataDiskGiB() {
		if r.PreviousGrowthOperationID != "" || r.PreviousGrowthSHA256 != "" || r.PreviousKind == "disk-growth" {
			return fail()
		}
	} else {
		if !teardownOperationID.MatchString(r.PreviousGrowthOperationID) || !teardownSHA256.MatchString(r.PreviousGrowthSHA256) || r.PreviousGrowthOperationID == r.OperationID || r.PreviousGrowthOperationID == r.ApplyOperationID || r.PreviousGrowthOperationID == r.RecoveryOperationID || r.PreviousKind == "provision" {
			return fail()
		}
		if (r.PreviousKind == "disk-growth") != (r.PreviousOperationID == r.PreviousGrowthOperationID) {
			return fail()
		}
		if r.PreviousKind == "disk-growth" && r.PreviousCompletionSHA256 != r.PreviousGrowthSHA256 {
			return fail()
		}
	}
	if !validVMMaintenanceCost(r.Cost, r.CreatedAt, r.ValidUntil) {
		return fail()
	}
	// Stop can reduce an already excessive running bill. Starting or restarting
	// must fit the original cost ceiling; fresh pricing is still an execution gate.
	if r.Action != "stop" && review.EnforceCostCeiling && r.Cost.RunningMonthlyMicros > review.MonthlyCostCeilingMicros {
		return fail()
	}
	return nil
}

func validVMMaintenanceCost(c VMMaintenanceCost, created, until time.Time) bool {
	if c.Currency != "USD" || !growthUTC(c.Month) || c.Month.Day() != 1 || c.Month.Hour() != 0 || c.Month.Minute() != 0 || c.Month.Second() != 0 || c.Month.Nanosecond() != 0 {
		return false
	}
	end := c.Month.AddDate(0, 1, 0)
	return !created.Before(c.Month) && created.Before(end) && !until.After(end) && c.Seconds == int64(end.Sub(c.Month)/time.Second) && c.RunningMonthlyMicros >= 0 && c.RetainedMonthlyMicros >= 0 && c.RetainedMonthlyMicros <= c.RunningMonthlyMicros && teardownSHA256.MatchString(c.RunningForecastSHA256) && teardownSHA256.MatchString(c.RetainedForecastSHA256) && growthUTC(c.ObservedAt) && growthUTC(c.ValidUntil) && !created.Before(c.ObservedAt) && created.Sub(c.ObservedAt) <= observation.MaxEvidenceLifetime && created.Before(c.ValidUntil) && c.ValidUntil.Sub(c.ObservedAt) <= VMMaintenanceReviewValidity
}

func (r VMMaintenanceReview) ValidAt(at time.Time) bool {
	return r.validate() == nil && growthUTC(at) && !at.Before(r.CreatedAt) && at.Before(r.ValidUntil)
}
func (r VMMaintenanceReview) SHA256() (string, error) {
	if err := r.validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// Steps are fixed by action and covered by the approval digest. The cloud lock
// remains held across every step, including both halves of a restart.
func (r VMMaintenanceReview) Steps() []string {
	if r.validate() != nil {
		return nil
	}
	steps := []string{"verify-current-lineage-recovery-and-ownership"}
	if r.Action != "start" {
		steps = append(steps, "authorize-preparation-admin-certificate", "exclude-host-automation")
		if r.PITREnabled {
			steps = append(steps, "pause-and-drain-pitr", "verify-protected-drain-bytes")
		} else {
			steps = append(steps, "verify-protected-base-backup")
		}
		steps = append(steps, "stop-original-pbm", "stop-original-mongodb", "stop-original-vm", "verify-stopped-vm-and-disks")
	}
	if r.Action != "stop" {
		steps = append(steps, "start-original-vm", "authorize-recovery-admin-certificate", "verify-original-host-and-disks", "resume-original-mongodb", "verify-tls-and-primary", "resume-original-pbm")
		if r.PITREnabled {
			steps = append(steps, "restore-pitr-and-verify-protection")
		} else {
			steps = append(steps, "verify-base-backup-protection")
		}
	}
	return append(steps, "record-completion-and-release")
}
