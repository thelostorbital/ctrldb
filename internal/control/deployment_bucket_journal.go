// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

const deploymentControlJournalLimit = MaxEnvelopeBytes + (256 << 10)

// This journal preserves one attempt, not permission to dispatch. Production
// admission must separately establish the required ownership, fresh credentials and
// permission/absence, and cleanup readiness. There is no reopen or retry path.
// A saved intent without a response is an ambiguous attempt, never an invitation
// to repeat insertion. Cross-process exclusivity must be established by the provider admission gate.
type deploymentInitialBucketRequest interface {
	provision.ControlBucketCreationRequest | provision.AuditBucketCreationRequest
}

type deploymentControlBucketJournal = deploymentBucketJournal[provision.ControlBucketCreationRequest]
type deploymentAuditBucketJournal = deploymentBucketJournal[provision.AuditBucketCreationRequest]

type deploymentBucketJournal[R deploymentInitialBucketRequest] struct {
	mu                                   sync.Mutex
	directory                            StateDirectory
	identity                             os.FileInfo
	approval                             DeploymentApproval
	request                              R
	intendedAt, until                    time.Time
	records                              map[string]deploymentAdmissionFile
	dispatchAttempted, responseAttempted bool
	dispatchedAt                         time.Time
}

func prepareDeploymentControlBucketJournal(directory StateDirectory, approval DeploymentApproval, admission []byte, until, at time.Time) (*deploymentControlBucketJournal, error) {
	return prepareDeploymentBucketJournal[provision.ControlBucketCreationRequest](directory, approval, admission, until, at)
}

func prepareDeploymentAuditBucketJournal(directory StateDirectory, approval DeploymentApproval, admission []byte, until, at time.Time) (*deploymentAuditBucketJournal, error) {
	return prepareDeploymentBucketJournal[provision.AuditBucketCreationRequest](directory, approval, admission, until, at)
}

func prepareDeploymentBucketJournal[R deploymentInitialBucketRequest](directory StateDirectory, approval DeploymentApproval, admission []byte, until, at time.Time) (*deploymentBucketJournal[R], error) {
	fail := func() (*deploymentBucketJournal[R], error) {
		return nil, invalidBootstrapRecord("bucket intent unavailable; preserve records and investigate")
	}
	if !approval.ValidAt(at) || !validUTC(until) || !at.Before(until) || len(admission) == 0 || len(admission) > 128<<10 || !json.Valid(admission) {
		return fail()
	}
	approval, err := ParseDeploymentApproval(approval.JSON())
	if err != nil {
		return fail()
	}
	plan, err := provision.Parse(approval.PlanJSON())
	if err != nil {
		return fail()
	}
	request, err := reviewedInitialBucketRequest[R](plan, at)
	if err != nil {
		return fail()
	}
	if approval.ValidUntil().Before(until) {
		until = approval.ValidUntil()
	}
	if _, err := NewStateDirectory(directory.path); err != nil {
		return fail()
	}
	identity, err := os.Lstat(directory.path)
	if err != nil {
		return fail()
	}
	j := &deploymentBucketJournal[R]{directory: directory, identity: identity, approval: approval, request: request, intendedAt: at, until: until, records: map[string]deploymentAdmissionFile{}}
	for _, kind := range []string{"intent", "response", "verification", "verified"} {
		if _, err := os.Lstat(j.path(kind)); !errors.Is(err, os.ErrNotExist) {
			return fail()
		}
	}
	err = j.write("intent", struct {
		Schema                 string
		Approval               json.RawMessage
		Request                R
		Admission              []byte
		IntendedAt, ValidUntil time.Time
	}{j.schema("Intent"), approval.JSON(), request, bytes.Clone(admission), at, until})
	if err != nil {
		return fail()
	}
	return j, nil
}

func (j *deploymentBucketJournal[R]) path(kind string) string {
	return filepath.Join(j.directory.path, "deployment-"+strings.ToLower(j.kind())+"-"+j.approval.Scope().OperationID+"."+kind+".json")
}

func (j *deploymentBucketJournal[R]) unchanged() error {
	if _, err := NewStateDirectory(j.directory.path); err != nil {
		return err
	}
	info, err := os.Lstat(j.directory.path)
	if err != nil || !os.SameFile(info, j.identity) {
		return ErrInvalidStateDirectory
	}
	for kind, saved := range j.records {
		info, err := os.Lstat(j.path(kind))
		if err != nil || !os.SameFile(info, saved.identity) {
			return ErrInvalidStateFile
		}
		raw, err := readPrivateFile(j.path(kind), deploymentControlJournalLimit)
		if err != nil || !bytes.Equal(raw, saved.data) {
			return ErrInvalidStateFile
		}
	}
	return nil
}

func (j *deploymentBucketJournal[R]) write(kind string, value any) error {
	if err := j.unchanged(); err != nil {
		return err
	}
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > deploymentControlJournalLimit {
		return ErrInvalidStateFile
	}
	if err := writePrivateFileExclusive(j.path(kind), raw); err != nil {
		return err
	}
	info, err := os.Lstat(j.path(kind))
	if err != nil {
		return ErrInvalidStateFile
	}
	j.records[kind] = deploymentAdmissionFile{bytes.Clone(raw), info}
	return j.unchanged()
}

// dispatchRequest checks the original local intent immediately before a caller's
// independently authorized insertion. The returned request is detached; this
// method confers no provider authority and may be consumed only once.
func (j *deploymentBucketJournal[R]) dispatchRequest(at time.Time) (R, error) {
	var zero R
	if j == nil {
		return zero, ErrInvalidStateFile
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.dispatchAttempted {
		return zero, ErrStateFileConflict
	}
	j.dispatchAttempted = true
	if j.responseAttempted || len(j.records) != 1 || !validUTC(at) || at.Before(j.intendedAt) || !at.Before(j.until) || j.unchanged() != nil {
		return zero, ErrInvalidStateFile
	}
	for _, kind := range []string{"response", "verification", "verified"} {
		if _, err := os.Lstat(j.path(kind)); !errors.Is(err, os.ErrNotExist) {
			return zero, ErrInvalidStateFile
		}
	}
	j.dispatchedAt = at
	return cloneInitialBucketRequest(j.request), nil
}

// recordResponse must run even after cancellation, expiry or a transport error.
// Raw bytes (including malformed/partial JSON) are evidence and stay byte-exact.
// No provider error strings are serialized. A failed persistence attempt is not
// retried, and callers must retain the original bytes themselves on any error.
func (j *deploymentBucketJournal[R]) recordResponse(raw []byte, transportSucceeded bool, dispatchedAt, receivedAt time.Time) error {
	if j == nil {
		return ErrInvalidStateFile
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.responseAttempted || j.dispatchedAt.IsZero() {
		return ErrStateFileConflict
	}
	j.responseAttempted = true
	if len(raw) > 128<<10 {
		return ErrInvalidStateFile
	}
	err := j.write("response", struct {
		Schema                   string
		ApprovalSHA256           string
		Response                 []byte
		TransportSucceeded       bool
		DispatchedAt, ReceivedAt time.Time
	}{j.schema("Response"), j.approval.Scope().EnvelopeSHA256, bytes.Clone(raw), transportSucceeded, dispatchedAt, receivedAt})
	if err != nil {
		return err
	}
	if !dispatchedAt.Equal(j.dispatchedAt) || !validUTC(dispatchedAt) || !validUTC(receivedAt) || dispatchedAt.Before(j.intendedAt) || !dispatchedAt.Before(j.until) || receivedAt.Before(dispatchedAt) || !receivedAt.Before(j.until) || receivedAt.Sub(dispatchedAt) > 30*time.Second || !transportSucceeded || len(raw) == 0 {
		return invalidBootstrapRecord("bucket response requires investigation")
	}
	return nil
}

func (j *deploymentBucketJournal[R]) kind() string {
	var zero R
	if _, ok := any(zero).(provision.ControlBucketCreationRequest); ok {
		return "Control"
	}
	return "Audit"
}
func (j *deploymentBucketJournal[R]) schema(record string) string {
	return "Deployment" + j.kind() + "Bucket" + record + "V1"
}
func reviewedInitialBucketRequest[R deploymentInitialBucketRequest](plan provision.Plan, at time.Time) (R, error) {
	var zero R
	if _, ok := any(zero).(provision.ControlBucketCreationRequest); ok {
		request, err := plan.ControlBucketRequest(at)
		return any(request).(R), err
	}
	request, err := plan.AuditBucketRequest(at)
	return any(request).(R), err
}
func cloneInitialBucketRequest[R deploymentInitialBucketRequest](request R) R {
	if control, ok := any(request).(provision.ControlBucketCreationRequest); ok {
		control.Body = bytes.Clone(control.Body)
		return any(control).(R)
	}
	audit := any(request).(provision.AuditBucketCreationRequest)
	audit.Body = bytes.Clone(audit.Body)
	return any(audit).(R)
}
