// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/controllerkey"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// SignCollectedGraceDelegation delegates the future lock of the exact reviewed
// old slot, independently of interactive approval expiry. It requires V2's
// after-grace policy and this session's freshly collected retirement evidence.
// Call it before SignCollectedRetirementEvidence consumes that collection.
// The grant still requires native admission, durable intent, worker readiness,
// current metadata/UUIDs and five-minute history; signing installs nothing.
func (h *ApplicationRotationHost) SignCollectedGraceDelegation(parent context.Context, draft hostoperation.ApplicationRotationRetirementEvidence, key crypto.Signer) ([]byte, error) {
	if h == nil || h.state == nil {
		return nil, errApplicationHistory
	}
	s := h.state
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func() ([]byte, error) { return nil, s.refuse() }
	if parent == nil || parent.Err() != nil || !s.current() || s.wire == nil || s.recovery == nil || s.retirementCollected == nil || draft != *s.retirementCollected || draft.RecoverySHA256 != s.recovery.SHA256() || draft.ValidUntil.After(s.until) {
		return fail()
	}
	rawEvidence, err := json.Marshal(draft)
	if err != nil {
		return fail()
	}
	digest := backupHash(rawEvidence)
	if s.graceSignedFor == digest {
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
	report, err := s.retainedHandover(s.last)
	if err != nil {
		return fail()
	}
	request, err := applicationRotationHistoryRequest(s.history, s.public, s.signed, s.last)
	if err != nil {
		return fail()
	}
	raw, err := json.Marshal(request)
	if err != nil {
		return fail()
	}
	parsed, err := hostoperation.ParseApplicationRotationRequest(raw, s.last)
	if err != nil {
		return fail()
	}
	value, err := hostoperation.DraftApplicationGraceDelegation(parsed, report, *s.retirementCollected, s.last)
	if err != nil {
		return fail()
	}
	raw, err = json.Marshal(value)
	if err != nil || !current() {
		return fail()
	}
	signature, err := controllerkey.Sign(key, s.history.grant.SessionKeySHA256(), hostoperation.ApplicationGraceDelegationSigningBytes(raw))
	if err != nil || !current() {
		return fail()
	}
	envelope, err := json.Marshal(hostoperation.ApplicationGraceDelegationEnvelope{Schema: "HostApplicationGraceDelegationEnvelopeV1", Delegation: raw, Signature: signature})
	if err != nil || len(envelope) > hostoperation.MaxApplicationGraceDelegationBytes || !current() {
		return fail()
	}
	s.graceSignedFor = digest
	s.graceAdmission = &applicationGraceAdmission{envelope: bytes.Clone(envelope), value: value, recoverySHA256: s.recovery.SHA256()}
	return envelope, nil
}

// Retained only after this session signs its freshly collected evidence. Public
// drafts or a separately valid signature cannot substitute for that collection.
type applicationGraceAdmission struct {
	envelope                     []byte
	value                        hostoperation.ApplicationGraceDelegation
	recoverySHA256               string
	retirementAccepted, accepted bool
}

func (g *applicationGraceAdmission) fresh(s *applicationRotationHostState, now time.Time) bool {
	if g == nil || s == nil || s.recovery == nil || s.handover == nil || s.graceSignedFor != g.value.RetirementEvidenceSHA256 || g.recoverySHA256 != s.recovery.SHA256() || now.Before(g.value.IssuedAt) || !now.Before(g.value.ScheduleBefore) {
		return false
	}
	raw, err := json.Marshal(s.request)
	report, reportErr := s.retainedHandover(now)
	return err == nil && reportErr == nil && backupHash(raw) == g.value.RequestSHA256 && report.SHA256() == g.value.HandoverSHA256
}
func (g *applicationGraceAdmission) matchesRetirement(s *applicationRotationHostState, raw []byte, now time.Time) bool {
	if !g.fresh(s, now) || g.retirementAccepted || g.accepted {
		return false
	}
	var e hostoperation.ApplicationRotationRetirementEvidenceEnvelope
	return canonicalGrowthRecord(raw, &e) && e.Schema == "HostApplicationRotationRetirementEvidenceEnvelopeV1" && backupHash(e.Evidence) == g.value.RetirementEvidenceSHA256 && ed25519.Verify(s.public, hostoperation.ApplicationRotationRetirementEvidenceSigningBytes(e.Evidence), e.Signature)
}
func (g *applicationGraceAdmission) matchesDelegation(s *applicationRotationHostState, raw []byte, now time.Time) bool {
	return g.fresh(s, now) && g.retirementAccepted && !g.accepted && bytes.Equal(raw, g.envelope)
}
