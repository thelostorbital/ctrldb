// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/hostlock"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

var ErrMaintenanceRequest = errors.New("VM maintenance request unavailable, expired or mismatched")

const MaintenanceRequestLifetime = 2 * time.Minute

// MaintenanceResumeEvidenceLifetime bounds how long after the resumed host's
// health receipt the controller's recovery proof (PITR bytes, both route reads
// and a fresh provider check) may be presented. At measured provider speed the
// proof takes about 3.5 minutes, longer than one request lifetime; it uses the
// same 10-minute lifetime as the backup byte proofs (owner decision 6 Dec 2026;
// applied here as a coordinator decision under owner delegation, 6 Dec 2026).
// The health receipt's own freshness checks are unchanged.
const MaintenanceResumeEvidenceLifetime = 10 * time.Minute

// MaintenanceRequest carries the approved review and the controller's latest
// verified acquisition read. Transport must authenticate the controller. Imported
// bytes are never provider evidence or authority to pause/stop/start anything.
// The independently trusted enrollment key is deliberately not selected here.
type MaintenanceRequest struct {
	Schema            string          `json:"schema"`
	Review            json.RawMessage `json:"review"`
	ApprovalSHA256    string          `json:"approvalSha256"`
	AcquisitionSHA256 string          `json:"acquisitionSha256"`
	Lock              json.RawMessage `json:"lock"`
	LockGeneration    string          `json:"lockGeneration"`
	IssuedAt          time.Time       `json:"issuedAt"`
	ValidUntil        time.Time       `json:"validUntil"`
}

// ParsedMaintenanceRequest is detached request data only. A host must match its
// authenticated enrollment, independently read the live lock and resources,
// retain automation exclusion and persist intent before any maintenance effect.
type ParsedMaintenanceRequest struct {
	request MaintenanceRequest
	review  vmmaintenance.Review
	binding hostlock.ReviewBinding
	prior   hostlock.Held
	digest  string
}

func ParseMaintenanceRequest(raw []byte, now time.Time) (ParsedMaintenanceRequest, error) {
	fail := func() (ParsedMaintenanceRequest, error) { return ParsedMaintenanceRequest{}, ErrMaintenanceRequest }
	if len(raw) == 0 || len(raw) > vmmaintenance.MaxReviewBytes+(128<<10) || now.IsZero() || now.Location() != time.UTC {
		return fail()
	}
	var r MaintenanceRequest
	if json.Unmarshal(raw, &r) != nil {
		return fail()
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(raw, canonical) || r.Schema != "HostVMMaintenanceRequestV1" || !hashPattern.MatchString(r.ApprovalSHA256) || !hashPattern.MatchString(r.AcquisitionSHA256) || !validBootNumber(r.LockGeneration) {
		return fail()
	}
	if r.IssuedAt.IsZero() || r.IssuedAt.Location() != time.UTC || r.ValidUntil.Location() != time.UTC || now.Before(r.IssuedAt) || !now.Before(r.ValidUntil) || r.ValidUntil.After(r.IssuedAt.Add(MaintenanceRequestLifetime)) {
		return fail()
	}
	review, err := vmmaintenance.Parse(r.Review)
	if err != nil || review.Schema != "VMMaintenanceReviewV1" || review.CreatedAt.IsZero() || review.CreatedAt.Location() != time.UTC || review.ValidUntil.Location() != time.UTC || r.IssuedAt.Before(review.CreatedAt) || r.ValidUntil.After(review.ValidUntil) || review.ValidUntil.After(review.CreatedAt.Add(vmmaintenance.ReviewValidity)) || !review.DowntimeAcknowledged || !review.RecurringChargesAcknowledged || !review.ManualRecoveryOnFailure || review.PITRGapAcknowledged != review.PITREnabled || !review.DeletionProtection || review.BootDiskAutoDelete || review.DataDiskAutoDelete {
		return fail()
	}
	switch review.Action {
	case "stop", "restart":
		if review.InstanceStatus != "RUNNING" || review.PreviousKind == "vm-stop" {
			return fail()
		}
	case "start":
		if review.InstanceStatus != "TERMINATED" || review.PreviousKind != "vm-stop" {
			return fail()
		}
	default:
		return fail()
	}
	for _, op := range []string{review.OperationID, review.ApplyOperationID, review.PreviousOperationID, review.RecoveryOperationID} {
		if !operationPattern.MatchString(op) {
			return fail()
		}
	}
	if review.OperationID == review.ApplyOperationID || review.OperationID == review.PreviousOperationID || review.OperationID == review.RecoveryOperationID {
		return fail()
	}
	for _, hash := range []string{review.ApplyApprovalSHA256, review.PreviousCompletionSHA256, review.OriginalVolumeSHA256, review.EnrollmentSHA256, review.ServiceEvidenceSHA256, review.ResourceObservationSHA256, review.RecoverySHA256} {
		if !hashPattern.MatchString(hash) {
			return fail()
		}
	}
	if review.ServiceEvidenceSHA256 == strings.Repeat("0", 64) || review.ResourceObservationSHA256 == strings.Repeat("0", 64) {
		return fail()
	}
	digest := maintenanceDigest(r.Review)
	binding := hostlock.ReviewBinding{Account: review.Account, Project: review.Project, Environment: review.Environment, WorkflowID: domain.VMMaintenanceWorkflowID, OperationID: review.OperationID, PlanID: "plan-" + digest[:16], ReviewSHA256: digest, ApprovalSHA256: r.ApprovalSHA256, AcquisitionSHA256: r.AcquisitionSHA256, AuthorizationValidUntil: review.ValidUntil}
	prior, err := hostlock.ParseHeld(r.Lock, review.Project, review.Environment, r.IssuedAt)
	if err != nil || !prior.MatchesReview(binding, now) || r.ValidUntil.After(prior.ValidUntil()) {
		return fail()
	}
	// json.Unmarshal owns all slices; neither caller buffers nor returned copies
	// can alter the retained request and its canonical digest.
	return ParsedMaintenanceRequest{r, review, binding, prior, maintenanceDigest(raw)}, nil
}
func maintenanceDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func (r ParsedMaintenanceRequest) SHA256() string { return r.digest }
func (r ParsedMaintenanceRequest) fresh(now time.Time) bool {
	return r.digest != "" && !now.Before(r.request.IssuedAt) && now.Before(r.request.ValidUntil) && r.prior.MatchesReview(r.binding, now)
}

// observeEnrolledMaintenanceRequest establishes only an initial, read-only
// request/enrollment/owner binding. It does not create a maintenance session,
// prove recovery/service/volume custody, exclude automations or permit mutation.
// The enrollment pin must come from authenticated original creation history.
func observeEnrolledMaintenanceRequest(ctx context.Context, root *os.Root, r ParsedMaintenanceRequest, pin string, metadata, api *http.Client) (maintenanceLockObservation, error) {
	fail := func() (maintenanceLockObservation, error) { return maintenanceLockObservation{}, ErrMaintenanceRequest }
	if ctx == nil || ctx.Err() != nil || !r.fresh(walltime.Now()) {
		return fail()
	}
	ctx, cancel := context.WithDeadline(ctx, r.request.ValidUntil)
	defer cancel()
	proof, records, activation, err := loadActivatedBoot(root, pin, walltime.Now())
	if err != nil || !r.matchesEnrollment(proof, records) {
		return fail()
	}
	c := proof.Configuration()
	owner, err := observeMaintenanceLock(ctx, c.Control, c.Resources, r.binding, r.prior, r.request.LockGeneration, metadata, api)
	if err != nil || ctx.Err() != nil || !r.fresh(walltime.Now()) || revalidateBootEnrollment(root, records) != nil || activation.revalidate(root) != nil {
		return fail()
	}
	if r.request.ValidUntil.Before(owner.validUntil) {
		owner.validUntil = r.request.ValidUntil
	}
	if !owner.fresh(c.Control, walltime.Now()) {
		return fail()
	}
	return owner, nil
}

func (r ParsedMaintenanceRequest) matchesEnrollment(proof *SignedBootAuthorization, records map[string]enrollmentFileRecord) bool {
	if proof == nil || r.digest == "" || len(records) != 7 {
		return false
	}
	c, v := proof.Configuration(), r.review
	if proof.grant.OperationID != v.ApplyOperationID || c.Control.Environment != v.Environment || c.Resources.Project != v.Project || c.Resources.ProjectNumber != v.ProjectNumber || c.Resources.Zone != v.Zone || c.Resources.InstanceName != v.Instance.Name || c.Resources.InstanceID != v.Instance.ID || c.Resources.BootDisk.Name != v.BootDisk.Name || c.Resources.BootDisk.ID != v.BootDisk.ID || c.Resources.DataDisk.Name != v.DataDisk.Name || c.Resources.DataDisk.ID != v.DataDisk.ID || c.Resources.DataDisk.DeviceName != v.DeviceName || c.StackDirectory != v.Stack || c.DataMount != v.MountPoint || c.FilesystemUUID != v.FilesystemUUID || maintenanceDigest(records["controller-enrollment.result.json"].data) != v.EnrollmentSHA256 {
		return false
	}
	var enrollment SessionEnrollmentReceipt
	if json.Unmarshal(records["controller-enrollment.result.json"].data, &enrollment) != nil {
		return false
	}
	input, err := ParseRunnerInput(records["operation-input.json"].data, enrollment.RecordedAt)
	if err != nil || input.RestoreRehearsal() || input.configuration.MachineType() != v.MachineType || input.configuration.Revision() != c.ManifestSHA256 {
		return false
	}
	var manifest struct {
		Spec struct {
			PBM struct {
				PITR struct {
					Enabled bool `json:"enabled"`
				} `json:"pitr"`
			} `json:"pbm"`
		} `json:"spec"`
	}
	return json.Unmarshal(input.input.Manifest, &manifest) == nil && manifest.Spec.PBM.PITR.Enabled == v.PITREnabled
}
