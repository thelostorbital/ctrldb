// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"maps"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// CollectOriginalApplicationRotationEvidence reads the exact recovery chunk
// retained by the authenticated host exchange. Secret access may be observed
// before recovery, but must belong to this request and remain fresh throughout.
// The result is unsigned; the controller must sign and submit it through the
// same session. No provider mutation, credential payload read, or password
// authority is available here. Any refusal consumes the retained session.
func (c *ReadClient) CollectOriginalApplicationRotationEvidence(ctx context.Context, session *ApplicationRotationHost, secret ApplicationSecretAccessObservation, maxBytes int64) (hostoperation.ApplicationRotationControllerEvidence, error) {
	var read applicationRotationByteReader
	if c != nil && c.boundary != nil && c.clock != nil && c.evidenceTTL > 0 {
		read = func(ctx context.Context, h *ApplicationHistory, r hostoperation.ApplicationRotationRecoveryObservation, cap int64) (hostoperation.PITRWindowEndByteVerification, error) {
			source, original, err := applicationRotationBackupSource(h)
			if err != nil || ctx.Err() != nil {
				return hostoperation.PITRWindowEndByteVerification{}, errApplicationHistory
			}
			proof, err := c.VerifyBackupPITRWindowEndBytes(ctx, h.source.inputs.Account, original.Home, original.HomeBucket, r.RecoveryInput.Completed, r.WindowEnd, cap)
			if err != nil || ctx.Err() != nil || !source.unchanged() {
				return hostoperation.PITRWindowEndByteVerification{}, errApplicationHistory
			}
			return proof, nil
		}
	}
	return collectApplicationRotationEvidence(ctx, session, secret, maxBytes, read)
}

// Extend a detached record index: the shared application history remains
// immutable for concurrent read-only callers. The collector brackets provider
// reads with the extended index as well as the original application records.
func applicationRotationBackupSource(h *ApplicationHistory) (*diskGrowthSource, BackupConfigurationRequest, error) {
	if h == nil || h.source == nil || !h.source.unchanged() {
		return nil, BackupConfigurationRequest{}, errApplicationHistory
	}
	source := *h.source
	source.files = maps.Clone(h.source.files)
	original, err := source.originalBackupConfiguration()
	if err != nil {
		return nil, BackupConfigurationRequest{}, errApplicationHistory
	}
	return &source, original, nil
}

type applicationRotationByteReader func(context.Context, *ApplicationHistory, hostoperation.ApplicationRotationRecoveryObservation, int64) (hostoperation.PITRWindowEndByteVerification, error)

func collectApplicationRotationEvidence(parent context.Context, session *ApplicationRotationHost, secret ApplicationSecretAccessObservation, maxBytes int64, read applicationRotationByteReader) (hostoperation.ApplicationRotationControllerEvidence, error) {
	if session == nil || session.state == nil {
		return hostoperation.ApplicationRotationControllerEvidence{}, errApplicationHistory
	}
	s := session.state
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func() (hostoperation.ApplicationRotationControllerEvidence, error) {
		return hostoperation.ApplicationRotationControllerEvidence{}, s.refuse()
	}
	if parent == nil || parent.Err() != nil || read == nil || maxBytes <= 0 || maxBytes > 1<<40 || !s.current() || s.wire == nil || s.recovery == nil || len(s.signed) == 0 {
		return fail()
	}
	recovery := *s.recovery
	if recovery.WindowEnd.Chunk.Size <= 0 || recovery.WindowEnd.Chunk.Size > maxBytes || !secret.MatchesRotationReview(s.request.Review, s.last) || secret.observedAt.Before(s.request.IssuedAt) {
		return fail()
	}
	until := s.until
	for _, bound := range []time.Time{s.request.ValidUntil, recovery.ValidUntil, secret.validUntil, secret.metadata.validUntil} {
		if bound.Before(until) {
			until = bound
		}
	}
	ctx, cancel := context.WithDeadline(s.ctx, until)
	defer cancel()
	stop := context.AfterFunc(parent, cancel)
	defer stop()
	current := func() bool {
		if parent.Err() != nil || ctx.Err() != nil || !s.current() {
			return false
		}
		// Challenge checks live transport and the renewed request deadline; its
		// original request hash is deliberately not used as the current binding.
		if _, err := s.wire.Challenge(); err != nil {
			return false
		}
		now := s.clock().UTC()
		if now.Before(s.last) || !now.Before(until) {
			return false
		}
		s.last = now
		return true
	}
	if !current() {
		return fail()
	}
	number, err := s.identity(withFreshReads(ctx))
	if err != nil || number != s.history.source.number || !current() {
		return fail()
	}
	proof, err := read(withFreshReads(ctx), s.history, recovery, maxBytes)
	if err != nil || !current() {
		return fail()
	}
	number, err = s.identity(withFreshReads(ctx))
	if err != nil || number != s.history.source.number || !current() {
		return fail()
	}
	value, err := DraftOriginalApplicationRotationEvidence(s.history, s.public, s.signed, recovery, secret, proof, s.last)
	if err != nil || !current() || !s.last.Before(value.ValidUntil) {
		return fail()
	}
	// The provider/SSH bounds can be earlier than any individual observation.
	if until.Before(value.ValidUntil) {
		value.ValidUntil = until
	}
	s.collected = &value
	return value, nil
}
