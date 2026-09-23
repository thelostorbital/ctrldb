// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

const deploymentControlJournalLimit = MaxEnvelopeBytes + (256 << 10)

// This journal preserves one attempt, not permission to dispatch. Production
// admission must separately establish audit ownership, fresh credentials and
// permission/absence, and cleanup readiness. There is no reopen or retry path.
// A saved intent without a response is an ambiguous attempt, never an invitation
// to repeat insertion. Cross-process exclusivity still requires audit ownership.
type deploymentControlBucketJournal struct {
	mu                                   sync.Mutex
	directory                            StateDirectory
	identity                             os.FileInfo
	approval                             DeploymentApproval
	request                              provision.ControlBucketCreationRequest
	intendedAt, until                    time.Time
	records                              map[string]deploymentAdmissionFile
	dispatchAttempted, responseAttempted bool
	dispatchedAt                         time.Time
}

func prepareDeploymentControlBucketJournal(directory StateDirectory, approval DeploymentApproval, admission []byte, until, at time.Time) (*deploymentControlBucketJournal, error) {
	fail := func() (*deploymentControlBucketJournal, error) {
		return nil, invalidBootstrapRecord("control bucket intent unavailable; preserve records and investigate")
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
	request, err := plan.ControlBucketRequest(at)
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
	j := &deploymentControlBucketJournal{directory: directory, identity: identity, approval: approval, request: request, intendedAt: at, until: until, records: map[string]deploymentAdmissionFile{}}
	for _, kind := range []string{"intent", "response", "verification", "verified"} {
		if _, err := os.Lstat(j.path(kind)); !errors.Is(err, os.ErrNotExist) {
			return fail()
		}
	}
	err = j.write("intent", struct {
		Schema                 string
		Approval               json.RawMessage
		Request                provision.ControlBucketCreationRequest
		Admission              []byte
		IntendedAt, ValidUntil time.Time
	}{"DeploymentControlBucketIntentV1", approval.JSON(), request, bytes.Clone(admission), at, until})
	if err != nil {
		return fail()
	}
	return j, nil
}

func (j *deploymentControlBucketJournal) path(kind string) string {
	return filepath.Join(j.directory.path, "deployment-control-"+j.approval.Scope().OperationID+"."+kind+".json")
}

func (j *deploymentControlBucketJournal) unchanged() error {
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

func (j *deploymentControlBucketJournal) write(kind string, value any) error {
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
func (j *deploymentControlBucketJournal) dispatchRequest(at time.Time) (provision.ControlBucketCreationRequest, error) {
	if j == nil {
		return provision.ControlBucketCreationRequest{}, ErrInvalidStateFile
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.dispatchAttempted {
		return provision.ControlBucketCreationRequest{}, ErrStateFileConflict
	}
	j.dispatchAttempted = true
	if j.responseAttempted || len(j.records) != 1 || !validUTC(at) || at.Before(j.intendedAt) || !at.Before(j.until) || j.unchanged() != nil {
		return provision.ControlBucketCreationRequest{}, ErrInvalidStateFile
	}
	for _, kind := range []string{"response", "verification", "verified"} {
		if _, err := os.Lstat(j.path(kind)); !errors.Is(err, os.ErrNotExist) {
			return provision.ControlBucketCreationRequest{}, ErrInvalidStateFile
		}
	}
	j.dispatchedAt = at
	request := j.request
	request.Body = bytes.Clone(request.Body)
	return request, nil
}

// recordResponse must run even after cancellation, expiry or a transport error.
// Raw bytes (including malformed/partial JSON) are evidence and stay byte-exact.
// No provider error strings are serialized. A failed persistence attempt is not
// retried, and callers must retain the original bytes themselves on any error.
func (j *deploymentControlBucketJournal) recordResponse(raw []byte, transportSucceeded bool, dispatchedAt, receivedAt time.Time) error {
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
	}{"DeploymentControlBucketResponseV1", j.approval.Scope().EnvelopeSHA256, bytes.Clone(raw), transportSucceeded, dispatchedAt, receivedAt})
	if err != nil {
		return err
	}
	if !dispatchedAt.Equal(j.dispatchedAt) || !validUTC(dispatchedAt) || !validUTC(receivedAt) || dispatchedAt.Before(j.intendedAt) || !dispatchedAt.Before(j.until) || receivedAt.Before(dispatchedAt) || !receivedAt.Before(j.until) || receivedAt.Sub(dispatchedAt) > 30*time.Second || !transportSucceeded || len(raw) == 0 {
		return invalidBootstrapRecord("control bucket response requires investigation")
	}
	return nil
}
