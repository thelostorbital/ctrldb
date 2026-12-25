// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"

	"github.com/thelostorbital/ctrldb/internal/control"
)

// PrepareRenewal never establishes ownership. It admits one CAS under this
// store's exact original, still-live handle, with the existing lease as a hard
// deadline for admission, dispatch and verification.
func (s *deploymentLockStore) PrepareRenewal(ctx context.Context, generation uint64, draft control.LockRecordV2) error {
	if s == nil {
		return errDeploymentLockInsert
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func() error { s.failed = true; s.prepared = nil; return errDeploymentLockInsert }
	if s.failed || s.released || s.owned == nil || s.prepared != nil || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	at := s.read.clock().UTC()
	original := cloneDeploymentLockHandle(*s.owned)
	_, raw, err := control.SealLockRecordV2(draft)
	if err != nil {
		return fail()
	}
	draft, err = control.ParseLockRecordV2(raw)
	if err != nil || at.Before(s.last) || generation != original.Descriptor.Generation || !deploymentLockMatchesApproval(draft, s.approval, at) || control.ValidateRenewedLockV2(original.Record, draft) != nil || !at.Before(*original.Record.LeaseUntil) || !at.Before(*original.Record.AuthorizationValidUntil) {
		return fail()
	}
	continuityUntil := *original.Record.LeaseUntil
	if original.Record.AuthorizationValidUntil.Before(continuityUntil) {
		continuityUntil = *original.Record.AuthorizationValidUntil
	}
	bounded, cancel := context.WithTimeout(ctx, continuityUntil.Sub(at))
	defer cancel()
	observed, access, admission, until, err := s.observeReusing(bounded, &draft)
	finished := s.read.clock().UTC()
	if err != nil || bounded.Err() != nil || ctx.Err() != nil || finished.Before(s.last) || !finished.Before(continuityUntil) || !finished.Before(until) || !s.transition(observed, generation, draft, finished) {
		return fail()
	}
	if continuityUntil.Before(until) {
		until = continuityUntil
	}
	s.last = finished
	s.prepared = &deploymentLockPreparation{parent: ctx, owned: &original, draft: draft, generation: generation, observation: observed, access: access, admission: bytes.Clone(admission), preparedAt: finished, until: until}
	return nil
}
