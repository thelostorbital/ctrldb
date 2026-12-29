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

// CanRefresh compares parsed request continuity, not signature authenticity or
// live host custody. Refresh independently verifies both before accepting it.
func (previous ParsedApplicationRotationRequest) CanRefresh(next ParsedApplicationRotationRequest, now time.Time) bool {
	if now.IsZero() || now.Location() != time.UTC || !previous.fresh(now) || !next.fresh(now) || previous.binding != next.binding ||
		previous.request.ApprovalSHA256 != next.request.ApprovalSHA256 || previous.request.AcquisitionSHA256 != next.request.AcquisitionSHA256 ||
		!next.request.IssuedAt.After(previous.request.IssuedAt) || !next.request.ValidUntil.After(previous.request.ValidUntil) ||
		!next.prior.Continues(previous.prior, now) || (previous.prior.SHA256() == next.prior.SHA256()) != (previous.request.LockGeneration == next.request.LockGeneration) {
		return false
	}
	before, err := json.Marshal(previous.request.Review)
	if err != nil {
		return false
	}
	after, err := json.Marshal(next.request.Review)
	return err == nil && bytes.Equal(before, after)
}

// Refresh extends only an unexpired session with a new original-controller
// signature for the identical review, approval and acquisition. Every retained
// local handle and the latest provider ownership observation must still hold.
// There is no recovery across expiration, refusal, closure or process restart.
func (s *ApplicationRotationCustody) Refresh(ctx context.Context, envelope []byte) error {
	if s == nil {
		return ErrApplicationRotationRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func() error { s.failed = true; s.clearRecoveryEvidence(); return ErrApplicationRotationRequest }
	if s.checkLocal(ctx) != nil {
		return fail()
	}
	next, err := VerifyApplicationRotationEnvelope(s.root, s.pin, envelope, walltime.Now())
	if err != nil || !s.request.CanRefresh(next, walltime.Now()) || s.revalidate(ctx, next) != nil || !s.request.CanRefresh(next, walltime.Now()) {
		return fail()
	}
	s.request = next
	s.clearRecoveryEvidence()
	return nil
}
