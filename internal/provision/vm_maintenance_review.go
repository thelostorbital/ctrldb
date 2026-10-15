// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostvolume"
)

const VMMaintenanceReviewValidity = 30 * time.Minute

// VMMaintenanceCost shows both running and retained infrastructure charges.
// Stopping compute does not erase storage/network charges. These forecasts
// must be independently repriced at execution; imported hashes prove no price.
type VMMaintenanceCost struct {
	Currency               string    `json:"currency"`
	Month                  time.Time `json:"month"`
	Seconds                int64     `json:"seconds"`
	RunningMonthlyMicros   int64     `json:"runningMonthlyMicros"`
	RetainedMonthlyMicros  int64     `json:"retainedMonthlyMicros"`
	RunningForecastSHA256  string    `json:"runningForecastSha256"`
	RetainedForecastSHA256 string    `json:"retainedForecastSha256"`
	ObservedAt             time.Time `json:"observedAt"`
	ValidUntil             time.Time `json:"validUntil"`
}

// VMMaintenanceReview describes one stop, start or restart of the same owned
// single-node VM and disks. The executor must read the complete operation chain
// and original creation records; hashes and names are not custody evidence.
// Stop ends in TERMINATED. Start requires a verified preceding stop. Restart
// retains one owner through shutdown, startup and renewed protection checks.
type VMMaintenanceReview struct {
	Schema                       string             `json:"schema"`
	Action                       string             `json:"action"`
	Account                      string             `json:"account"`
	Project                      string             `json:"project"`
	ProjectNumber                string             `json:"projectNumber"`
	Environment                  string             `json:"environment"`
	OperationID                  string             `json:"operationId"`
	ApplyOperationID             string             `json:"applyOperationId"`
	ApplyApprovalSHA256          string             `json:"applyApprovalSha256"`
	ApplyApprovedAt              time.Time          `json:"applyApprovedAt"`
	ApplyPlan                    json.RawMessage    `json:"applyPlan"`
	PreviousOperationID          string             `json:"previousOperationId"`
	PreviousKind                 string             `json:"previousKind"`
	PreviousCompletionSHA256     string             `json:"previousCompletionSha256"`
	PreviousGrowthOperationID    string             `json:"previousGrowthOperationId,omitempty"`
	PreviousGrowthSHA256         string             `json:"previousGrowthSha256,omitempty"`
	Zone                         string             `json:"zone"`
	MachineType                  string             `json:"machineType"`
	Instance                     DiskGrowthIdentity `json:"instance"`
	BootDisk                     DiskGrowthIdentity `json:"bootDisk"`
	DataDisk                     DiskGrowthIdentity `json:"dataDisk"`
	BootSizeGiB                  int64              `json:"bootSizeGiB"`
	BootType                     string             `json:"bootType"`
	DataSizeGiB                  int64              `json:"dataSizeGiB"`
	DataType                     string             `json:"dataType"`
	DeviceName                   string             `json:"deviceName"`
	Stack                        string             `json:"stack"`
	MountPoint                   string             `json:"mountPoint"`
	FilesystemUUID               string             `json:"filesystemUUID"`
	OriginalVolumeSHA256         string             `json:"originalVolumeSha256"`
	InstanceStatus               string             `json:"instanceStatus"`
	DeletionProtection           bool               `json:"deletionProtection"`
	BootDiskAutoDelete           bool               `json:"bootDiskAutoDelete"`
	DataDiskAutoDelete           bool               `json:"dataDiskAutoDelete"`
	EnrollmentSHA256             string             `json:"enrollmentSha256"`
	ServiceEvidenceSHA256        string             `json:"serviceEvidenceSha256"`
	ResourceObservationSHA256    string             `json:"resourceObservationSha256"`
	RecoveryOperationID          string             `json:"recoveryOperationId"`
	RecoverySHA256               string             `json:"recoverySha256"`
	Cost                         VMMaintenanceCost  `json:"cost"`
	DowntimeAcknowledged         bool               `json:"downtimeAcknowledged"`
	PITREnabled                  bool               `json:"pitrEnabled"`
	PITRGapAcknowledged          bool               `json:"pitrGapAcknowledged"`
	RecurringChargesAcknowledged bool               `json:"recurringChargesAcknowledged"`
	ManualRecoveryOnFailure      bool               `json:"manualRecoveryOnFailure"`
	CreatedAt                    time.Time          `json:"createdAt"`
	ValidUntil                   time.Time          `json:"validUntil"`
}

func ParseVMMaintenanceReview(raw []byte) (VMMaintenanceReview, error) {
	fail := func() (VMMaintenanceReview, error) {
		return VMMaintenanceReview{}, rejected("VM maintenance review invalid or noncanonical")
	}
	if len(raw) == 0 || len(raw) > MaxPlanBytes+(64<<10) {
		return fail()
	}
	var r VMMaintenanceReview
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil {
		return fail()
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(canonical, raw) || r.validate() != nil {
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
					Enabled bool `json:"enabled"`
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
	if !r.Cost.valid(r.CreatedAt, r.ValidUntil) {
		return fail()
	}
	// Stop can reduce an already excessive running bill. Starting or restarting
	// must fit the original cost ceiling; fresh pricing is still an execution gate.
	if r.Action != "stop" && review.EnforceCostCeiling && r.Cost.RunningMonthlyMicros > review.MonthlyCostCeilingMicros {
		return fail()
	}
	return nil
}

func (c VMMaintenanceCost) valid(created, until time.Time) bool {
	if c.Currency != "USD" || !growthUTC(c.Month) || c.Month.Day() != 1 || c.Month.Hour() != 0 || c.Month.Minute() != 0 || c.Month.Second() != 0 || c.Month.Nanosecond() != 0 {
		return false
	}
	end := c.Month.AddDate(0, 1, 0)
	return !created.Before(c.Month) && created.Before(end) && !until.After(end) && c.Seconds == int64(end.Sub(c.Month)/time.Second) && c.RunningMonthlyMicros >= 0 && c.RetainedMonthlyMicros >= 0 && c.RetainedMonthlyMicros <= c.RunningMonthlyMicros && teardownSHA256.MatchString(c.RunningForecastSHA256) && teardownSHA256.MatchString(c.RetainedForecastSHA256) && growthUTC(c.ObservedAt) && growthUTC(c.ValidUntil) && !created.Before(c.ObservedAt) && created.Sub(c.ObservedAt) <= 5*time.Minute && !c.ValidUntil.Before(until) && c.ValidUntil.Sub(c.ObservedAt) <= VMMaintenanceReviewValidity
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
	steps := []string{"verify-current-lineage-recovery-and-ownership", "exclude-host-automation"}
	if r.Action != "start" {
		if r.PITREnabled {
			steps = append(steps, "pause-and-drain-pitr", "verify-protected-drain-bytes")
		} else {
			steps = append(steps, "verify-protected-base-backup")
		}
		steps = append(steps, "stop-original-pbm", "stop-original-mongodb", "stop-original-vm", "verify-stopped-vm-and-disks")
	}
	if r.Action != "stop" {
		steps = append(steps, "start-original-vm", "verify-original-host-and-disks", "resume-original-mongodb", "verify-tls-and-primary", "resume-original-pbm")
		if r.PITREnabled {
			steps = append(steps, "restore-pitr-and-verify-protection")
		} else {
			steps = append(steps, "verify-base-backup-protection")
		}
	}
	return append(steps, "record-completion-and-release")
}
