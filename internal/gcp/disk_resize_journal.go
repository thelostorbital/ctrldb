// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

// diskGrowthRevalidator must freshly establish original creation/volume custody,
// a verified recovery route, exact reviewed costs and resize permissions. Its
// receipt is retained for audit; serialized receipt bytes cannot recreate it.
// Capacity and continuous ownership are checked independently below.
type diskGrowthRevalidator interface {
	revalidateDiskGrowth(context.Context, control.DeploymentApproval) ([]byte, time.Time, error)
}

type diskResizeJournal struct {
	*deploymentWriteJournalFiles
	mu                    sync.Mutex
	approval              control.DeploymentApproval
	target                sdkDiskResizeTarget
	host                  HostDiskTarget
	boot, oldData         HostDiskCapacity
	started, until        time.Time
	consumed              bool
	submitted             *diskResizeSubmission
	confirmationAttempted bool
	growthGate            *diskGrowthExecutionGate
}

// prepareDiskResizeJournal reserves one create-only resize slot for an approved
// growth operation. It is forensic storage, not admission. Reopening the same
// operation cannot authorize redispatch, including after a partial response.
func prepareDiskResizeJournal(directory control.StateDirectory, approval control.DeploymentApproval, target sdkDiskResizeTarget, at, until time.Time) (*diskResizeJournal, error) {
	fail := func() (*diskResizeJournal, error) { return nil, errDiskResize }
	r, err := approval.ReviewedDiskGrowth()
	if err != nil || !approval.ValidAt(at) || !target.valid() || !iamValidUTC(at) || !iamValidUTC(until) || !at.Before(until) || until.After(approval.ValidUntil()) || until.Sub(at) > 15*time.Minute {
		return fail()
	}
	if target.Account != r.Account || target.Project != r.Project || target.Zone != r.Zone || target.DiskID != r.DataDisk.ID || target.DiskName != r.DataDisk.Name || target.OldSizeGiB != r.OldSizeGiB || target.NewSizeGiB != r.NewSizeGiB {
		return fail()
	}
	if _, err := control.NewStateDirectory(directory.Path()); err != nil {
		return fail()
	}
	info, err := os.Lstat(directory.Path())
	if err != nil {
		return fail()
	}
	host := HostDiskTarget{Account: r.Account, Project: r.Project, Zone: r.Zone,
		Instance: ComputeIdentity{Name: r.Instance.Name, ID: r.Instance.ID, CreatedAt: r.Instance.CreatedAt},
		Boot:     HostDiskIdentity{ComputeIdentity: ComputeIdentity{Name: r.BootDisk.Name, ID: r.BootDisk.ID, CreatedAt: r.BootDisk.CreatedAt}, Device: r.BootDisk.Name},
		Data:     HostDiskIdentity{ComputeIdentity: ComputeIdentity{Name: r.DataDisk.Name, ID: r.DataDisk.ID, CreatedAt: r.DataDisk.CreatedAt}, Device: r.DeviceName},
	}
	// Boot attachment device names are derived by the original instance request.
	// Review construction must check that original request before this stage.
	if !validHostDiskTarget(host, at) {
		return fail()
	}
	j := &diskResizeJournal{deploymentWriteJournalFiles: &deploymentWriteJournalFiles{directory: directory, directoryInfo: info, prefix: "deployment-disk-growth-" + r.OperationID + "-resize", records: map[string]deploymentLockJournalFile{}}, approval: approval, target: target, host: host, boot: HostDiskCapacity{r.BootSizeGiB, r.BootType}, oldData: HostDiskCapacity{r.OldSizeGiB, r.DataType}, started: at, until: until}
	for _, kind := range []string{"intent", "admission", "dispatch", "response", "submission", "outcome-intent", "outcome", "verified"} {
		if _, err := os.Lstat(j.path(kind)); !errors.Is(err, os.ErrNotExist) {
			return fail()
		}
	}
	if j.write("intent", struct {
		Schema                 string
		Approval               json.RawMessage
		Target                 sdkDiskResizeTarget
		IntendedAt, ValidUntil time.Time
	}{"DiskResizeIntentV1", approval.JSON(), target, at, until}) != nil {
		return fail()
	}
	return j, nil
}

// execute checks fresh recovery/cost/permission admission and repeated exact
// old capacity under the live approved owner, then invokes one provider write.
// Response bytes are persisted before interpreting success, even on timeout.
// A returned submission still requires operation and exact-capacity readback.
func (j *diskResizeJournal) execute(ctx context.Context, c *ReadClient, owner *control.DeploymentOwnership, gate diskGrowthRevalidator) (raw []byte, submission diskResizeSubmission, err error) {
	fail := func() ([]byte, diskResizeSubmission, error) {
		return bytes.Clone(raw), diskResizeSubmission{}, errDiskResize
	}
	if j == nil {
		return fail()
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.consumed {
		return fail()
	}
	j.consumed = true
	if c == nil || c.clock == nil || gate == nil || owner == nil || ctx == nil || ctx.Err() != nil || !j.unchanged() {
		return fail()
	}
	for _, kind := range []string{"admission", "dispatch", "response", "submission", "outcome-intent", "outcome", "verified"} {
		if _, err := os.Lstat(j.path(kind)); !errors.Is(err, os.ErrNotExist) {
			return fail()
		}
	}
	at := c.clock().UTC()
	if at.Before(j.started) || !at.Before(j.until) || !j.approval.ValidAt(at) {
		return fail()
	}
	var accepted diskResizeSubmission
	// refused names, in fixed text, the step that refused inside the stage.
	var refused string
	refuseStep := func(step int) error {
		if refused == "" {
			refused = fmt.Sprintf("resize step %d", step)
		}
		return errDiskResize
	}
	_, stageErr := control.DuringDiskGrowthStage(ctx, owner, j.approval, j.until, func(callCtx context.Context) error {
		receipt, admissionUntil, gateErr := gate.revalidateDiskGrowth(callCtx, j.approval)
		receipt = bytes.Clone(receipt)
		now := c.clock().UTC()
		if gateErr != nil {
			refused = refusalStage("gate", gateErr)
			return errDiskResize
		}
		if now.Before(at) || !now.Before(admissionUntil) || len(receipt) == 0 || len(receipt) > maxDiskGrowthAdmissionBytes || !json.Valid(receipt) {
			return refuseStep(1)
		}
		capacity, readErr := c.ObserveHostDiskCapacity(callCtx, j.host)
		now = c.clock().UTC()
		if readErr != nil || !capacity.Matches(j.host, j.boot, j.oldData, now) || !now.Before(admissionUntil) || !j.approval.ValidAt(now) || !j.unchanged() {
			return refuseStep(2)
		}
		if j.write("admission", struct {
			Schema                 string
			Receipt                []byte
			Host                   HostDiskTarget
			Boot, Data             HostDiskCapacity
			ObservedAt, ValidUntil time.Time
		}{"DiskResizeAdmissionV1", receipt, j.host, j.boot, j.oldData, capacity.Attachment().ObservedAt(), admissionUntil}) != nil {
			return refuseStep(3)
		}
		dispatched := c.clock().UTC()
		if dispatched.Before(now) || !dispatched.Before(j.until) || !dispatched.Before(admissionUntil) || !capacity.Matches(j.host, j.boot, j.oldData, dispatched) || !j.approval.ValidAt(dispatched) || callCtx.Err() != nil || !j.unchanged() {
			return refuseStep(4)
		}
		dispatchUntil := j.until
		if admissionUntil.Before(dispatchUntil) {
			dispatchUntil = admissionUntil
		}
		for _, kind := range []string{"dispatch", "response", "submission", "outcome-intent", "outcome", "verified"} {
			if _, err := os.Lstat(j.path(kind)); !errors.Is(err, os.ErrNotExist) {
				return refuseStep(5)
			}
		}
		if j.write("dispatch", struct {
			Schema, IntentSHA256, AdmissionSHA256 string
			DispatchedAt                          time.Time
		}{"DiskResizeDispatchV1", backupHash(j.records["intent"].data), backupHash(j.records["admission"].data), dispatched}) != nil {
			return refuseStep(6)
		}
		beforeCall := c.clock().UTC()
		if beforeCall.Before(dispatched) || !beforeCall.Before(dispatchUntil) || !capacity.Matches(j.host, j.boot, j.oldData, beforeCall) || callCtx.Err() != nil || !j.unchanged() {
			return refuseStep(7)
		}
		dispatched = beforeCall
		dispatchCtx, cancel := context.WithTimeout(callCtx, dispatchUntil.Sub(dispatched))
		response, transportErr := c.resizeDiskByID(dispatchCtx, j.target)
		ended := dispatchCtx.Err() != nil
		cancel()
		raw = bytes.Clone(response)
		received := c.clock().UTC()
		recordErr := j.write("response", struct {
			Schema                           string
			Response                         []byte
			TransportSucceeded, ContextEnded bool
			DispatchedAt, ReceivedAt         time.Time
		}{"DiskResizeResponseV1", raw, transportErr == nil, ended || callCtx.Err() != nil, dispatched, received})
		if recordErr != nil || transportErr != nil || ended || callCtx.Err() != nil || received.Before(dispatched) || !received.Before(dispatchUntil) {
			return refuseStep(8)
		}
		var parseErr error
		accepted, parseErr = parseDiskResizeSubmission(raw, j.target, dispatched, received)
		if parseErr != nil {
			return refuseStep(9)
		}
		if j.write("submission", struct{ Schema, IntentSHA256, ResponseSHA256, OperationID, OperationName string }{"DiskResizeSubmissionV1", backupHash(j.records["intent"].data), backupHash(j.records["response"].data), accepted.operationID, accepted.operationName}) != nil {
			return refuseStep(10)
		}
		return nil
	})
	if stageErr != nil || !j.unchanged() || !j.approval.ValidAt(c.clock().UTC()) {
		if refused != "" {
			if owned := control.OwnedWorkFailure(stageErr); owned != "" {
				refused += "; " + owned
			}
			return bytes.Clone(raw), diskResizeSubmission{}, refusalError{errDiskResize, refused}
		}
		return fail()
	}
	finished := c.clock().UTC()
	if finished.Before(accepted.receivedAt) || !finished.Before(j.until) {
		return fail()
	}
	saved := accepted
	saved.response = bytes.Clone(accepted.response)
	j.submitted = &saved
	j.growthGate, _ = gate.(*diskGrowthExecutionGate)
	return bytes.Clone(raw), accepted, nil
}
