// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

// In-memory, single-use admission only; never reconstructed from a receipt.
// The observed generation and all authority deadlines remain unchanged.
type deploymentLockPreparation struct {
	parent            context.Context
	owned             *control.BootstrapLockHandleV2
	draft             control.LockRecordV2
	generation        uint64
	observation       deploymentLockObservation
	access            deploymentControlAccess
	admission         []byte
	preparedAt, until time.Time
}

func (s *deploymentLockStore) PrepareAcquisition(ctx context.Context, generation uint64, draft control.LockRecordV2) error {
	if s == nil {
		return errDeploymentLockInsert
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func() error { s.failed = true; s.prepared = nil; return errDeploymentLockInsert }
	if s.failed || s.released || s.owned != nil || s.prepared != nil || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	at := s.read.clock().UTC()
	_, encoded, err := control.SealLockRecordV2(draft)
	if err != nil {
		return fail()
	}
	draft, err = control.ParseLockRecordV2(encoded)
	if err != nil || at.Before(s.last) || !deploymentLockMatchesApproval(draft, s.approval, at) || draft.State != control.LockStateHeld || draft.Client.HeartbeatSequence != 1 || !draft.AcquiredAt.Equal(*draft.HeartbeatAt) {
		return fail()
	}
	observed, access, admission, until, err := s.observe(ctx, &draft)
	finished := s.read.clock().UTC()
	if err != nil || ctx.Err() != nil || finished.Before(s.last) || !finished.Before(until) || !s.approval.ValidAt(finished) || (observed.exists && (observed.handle.Record.State != control.LockStateReleased || observed.handle.Descriptor.Generation != generation)) || (!observed.exists && generation != 0) {
		return fail()
	}
	s.last = finished
	s.prepared = &deploymentLockPreparation{parent: ctx, draft: draft, generation: generation, observation: observed, access: access, admission: bytes.Clone(admission), preparedAt: finished, until: until}
	return nil
}

func (s *deploymentLockStore) observeWrite(ctx context.Context, generation uint64, next control.LockRecordV2) (deploymentLockObservation, deploymentControlAccess, []byte, time.Time, error) {
	if s.prepared == nil {
		return s.observeReusing(ctx, &next)
	}
	p := s.prepared
	s.prepared = nil // Every attempted use consumes the preparation, including rejection.
	fail := func() (deploymentLockObservation, deploymentControlAccess, []byte, time.Time, error) {
		s.failed = true
		return deploymentLockObservation{}, deploymentControlAccess{}, nil, time.Time{}, errDeploymentLockInsert
	}
	at := s.read.clock().UTC()
	if s.failed || s.released || ctx == nil || ctx.Err() != nil || p.parent == nil || p.parent.Err() != nil || at.Before(s.last) || at.Before(p.preparedAt) || !at.Before(p.until) || generation != p.generation || p.access.guardSHA256 != s.guardSHA256 || !p.access.guardedFor(s.approval, s.original, p.access.guard, at) || !p.observation.freshFor(s.approval, s.original, at) || !deploymentLockMatchesApproval(next, s.approval, at) || next.HeartbeatAt == nil || next.HeartbeatAt.Before(p.preparedAt) {
		return fail()
	}
	// Bind every semantic field. Acquisition time is adjustable only for an
	// initial acquisition. Renewal keeps the original acquisition and sequence.
	wanted := p.draft
	schema := "DeploymentInitialAcquisitionPreparationV1"
	if p.owned == nil {
		if s.owned != nil || next.AcquiredAt == nil || next.AcquiredAt.Before(p.preparedAt) {
			return fail()
		}
		wanted.AcquiredAt = next.AcquiredAt
	} else {
		if s.owned == nil || s.owned.Descriptor != p.owned.Descriptor || !bytes.Equal(s.owned.Bytes, p.owned.Bytes) || control.ValidateRenewedLockV2(p.owned.Record, next) != nil || !at.Before(*p.owned.Record.LeaseUntil) || !at.Before(*p.owned.Record.AuthorizationValidUntil) {
			return fail()
		}
		schema = "DeploymentRenewalPreparationV1"
	}
	wanted.HeartbeatAt = next.HeartbeatAt
	wanted.LeaseUntil = next.LeaseUntil
	_, expected, err := control.SealLockRecordV2(wanted)
	_, actual, otherErr := control.SealLockRecordV2(next)
	if err != nil || otherErr != nil || !bytes.Equal(expected, actual) {
		return fail()
	}
	receipt, err := json.Marshal(struct {
		Schema                 string
		Draft                  control.LockRecordV2
		Generation             uint64
		Admission              []byte
		PreparedAt, ValidUntil time.Time
	}{schema, p.draft, p.generation, p.admission, p.preparedAt, p.until})
	if err != nil || len(receipt) > 128<<10 {
		return fail()
	}
	s.last = at
	return p.observation, p.access, receipt, p.until, nil
}
