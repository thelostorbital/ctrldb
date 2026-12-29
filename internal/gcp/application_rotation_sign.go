// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto"
	"encoding/json"

	"github.com/thelostorbital/ctrldb/internal/controllerkey"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// SignCollectedControllerEvidence signs exactly the evidence collected by this
// retained session, once, with the original enrolled controller key. A public
// draft cannot supply evidence or recover lost custody. Signing grants no
// password-changing authority; submit the envelope through the same session's
// controller-evidence command, where the host checks its retained observations.
// External signers may block, so cancellation, expiry and custody are checked
// again after signing before any bytes are returned. Refusal closes the session.
// The signer runs under the session gate and must not call back into the session.
func (h *ApplicationRotationHost) SignCollectedControllerEvidence(parent context.Context, draft hostoperation.ApplicationRotationControllerEvidence, key crypto.Signer) ([]byte, error) {
	if h == nil || h.state == nil {
		return nil, errApplicationHistory
	}
	s := h.state
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func() ([]byte, error) { return nil, s.refuse() }
	if parent == nil || parent.Err() != nil || !s.current() || s.wire == nil || s.recovery == nil || s.collected == nil || draft != *s.collected || draft.RecoverySHA256 != s.recovery.SHA256() || draft.ValidUntil.After(s.until) {
		return fail()
	}
	ctx, cancel := context.WithDeadline(s.ctx, draft.ValidUntil)
	defer cancel()
	stop := context.AfterFunc(parent, cancel)
	defer stop()
	current := func() bool {
		if parent.Err() != nil || ctx.Err() != nil || !s.current() {
			return false
		}
		if _, err := s.wire.Challenge(); err != nil {
			return false
		}
		now := s.clock().UTC()
		if now.Before(s.last) || now.Before(draft.IssuedAt) || !now.Before(draft.ValidUntil) {
			return false
		}
		s.last = now
		return true
	}
	if !current() {
		return fail()
	}
	raw, err := json.Marshal(*s.collected)
	if err != nil {
		return fail()
	}
	signature, err := controllerkey.Sign(key, s.history.grant.SessionKeySHA256(), hostoperation.ApplicationRotationEvidenceSigningBytes(raw))
	if err != nil || !current() {
		return fail()
	}
	envelope, err := json.Marshal(hostoperation.ApplicationRotationEvidenceEnvelope{Schema: "HostApplicationRotationEvidenceEnvelopeV1", Evidence: raw, Signature: signature})
	if err != nil || len(envelope) > hostoperation.MaxApplicationRotationEvidenceBytes || !current() {
		return fail()
	}
	s.collected = nil
	s.rotationAdmission = &applicationRotationAdmission{session: s, value: draft, recovery: *s.recovery, envelope: bytes.Clone(envelope)}
	return envelope, nil
}
