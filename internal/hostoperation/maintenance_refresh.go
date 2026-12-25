// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/walltime"
)

type MaintenanceRefreshRecord struct {
	Schema                string    `json:"schema"`
	OperationID           string    `json:"operationId"`
	ApprovalSHA256        string    `json:"approvalSHA256"`
	AcquisitionSHA256     string    `json:"acquisitionSHA256"`
	PreviousRequestSHA256 string    `json:"previousRequestSHA256"`
	RequestSHA256         string    `json:"requestSHA256"`
	PreviousLockSHA256    string    `json:"previousLockSHA256"`
	LockSHA256            string    `json:"lockSHA256"`
	PreviousGeneration    string    `json:"previousGeneration"`
	LockGeneration        string    `json:"lockGeneration"`
	RecordedAt            time.Time `json:"recordedAt"`
}

// A host session can cross the two-minute request window only through a new
// authenticated controller message for the same approval and unbroken cloud
// acquisition. Neither the old journal nor a matching later provider state
// can extend an expired request or adopt a new acquisition.
// CanRefresh checks detached request continuity. Callers must separately
// authenticate the next envelope and independently retain the live cloud owner.
func (previous ParsedMaintenanceRequest) CanRefresh(next ParsedMaintenanceRequest, now time.Time) bool {
	return validMaintenanceRefresh(previous, next, now)
}

func validMaintenanceRefresh(previous, next ParsedMaintenanceRequest, now time.Time) bool {
	return now.Location() == time.UTC && previous.fresh(now) && next.fresh(now) &&
		previous.binding == next.binding && bytes.Equal(previous.request.Review, next.request.Review) &&
		previous.request.ApprovalSHA256 == next.request.ApprovalSHA256 &&
		previous.request.AcquisitionSHA256 == next.request.AcquisitionSHA256 &&
		(previous.prior.SHA256() == next.prior.SHA256()) == (previous.request.LockGeneration == next.request.LockGeneration) &&
		next.request.IssuedAt.After(previous.request.IssuedAt) &&
		next.request.ValidUntil.After(previous.request.ValidUntil) &&
		next.prior.Continues(previous.prior, now)
}

// refresh is internal until the authenticated controller transport has a
// command that presents a freshly approved, independently parsed request. It
// preserves the original create-only fence and refuses a gap or changed owner.
func (s *maintenanceSession) refresh(ctx context.Context, next ParsedMaintenanceRequest) error {
	if s == nil || ctx == nil {
		return ErrMaintenanceRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func() error { s.failed = true; return ErrMaintenanceRequest }
	if s.failed || !validMaintenanceRefresh(s.request, next, walltime.Now()) || s.gate.check(ctx) != nil || s.native == nil || s.native.recheck(ctx) != nil || revalidateBootEnrollment(s.root, s.enrollment) != nil || s.activation.revalidate(s.root) != nil || s.checkJournal() != nil {
		return fail()
	}
	owner, err := observeEnrolledMaintenanceRequest(ctx, s.root, next, s.pin, s.metadata, s.api)
	if err != nil || !owner.fresh(s.native.proof.Configuration().Control, walltime.Now()) || s.gate.check(ctx) != nil || s.native.revalidate(ctx) != nil || s.checkJournal() != nil || !validMaintenanceRefresh(s.request, next, walltime.Now()) {
		return fail()
	}
	if s.recordRefresh(next, walltime.Now()) != nil {
		return fail()
	}
	if s.gate.check(ctx) != nil || s.native.recheck(ctx) != nil || s.checkJournal() != nil || !validMaintenanceRefresh(s.request, next, walltime.Now()) {
		return fail()
	}
	s.request = next
	return nil
}

// recordRefresh has no provider capability. The caller holds s.mu, the host
// gate and independently verified live owner; only exact chained bytes are
// fsynced. A partial write permanently leaves the maintenance fence in place.
func (s *maintenanceSession) recordRefresh(next ParsedMaintenanceRequest, now time.Time) error {
	if s == nil || len(s.refreshFiles) >= 64 || !validMaintenanceRefresh(s.request, next, now) || s.intent.OperationID != s.request.review.OperationID || s.checkJournal() != nil {
		return ErrMaintenanceRequest
	}
	previousSHA := s.intent.RequestSHA256
	if len(s.refreshFiles) > 0 {
		var last MaintenanceRefreshRecord
		if json.Unmarshal(s.refreshFiles[len(s.refreshFiles)-1].data, &last) != nil {
			return ErrMaintenanceRequest
		}
		previousSHA = last.RequestSHA256
	}
	if previousSHA != s.request.SHA256() {
		return ErrMaintenanceRequest
	}
	record := MaintenanceRefreshRecord{"HostMaintenanceRefreshV1", s.intent.OperationID, s.request.request.ApprovalSHA256, s.request.request.AcquisitionSHA256,
		s.request.SHA256(), next.SHA256(), s.request.prior.SHA256(), next.prior.SHA256(), s.request.request.LockGeneration, next.request.LockGeneration, now}
	dir, err := openMaintenanceDirectory(s.root)
	if err != nil {
		return ErrMaintenanceRequest
	}
	// writeStageRecord owns record durability; closing this directory handle
	// does not publish or commit additional bytes.
	defer func() { _ = dir.Close() }()
	name := maintenanceRefreshName(len(s.refreshFiles) + 1)
	if writeStageRecord(dir, name, record) != nil {
		return ErrMaintenanceRequest
	}
	raw, err := json.Marshal(record)
	if err != nil {
		return ErrMaintenanceRequest
	}
	identity, err := dir.Lstat(name)
	if err != nil {
		return ErrMaintenanceRequest
	}
	s.refreshFiles = append(s.refreshFiles, enrollmentFileRecord{raw, identity})
	if s.checkJournal() != nil {
		return ErrMaintenanceRequest
	}
	return nil
}
