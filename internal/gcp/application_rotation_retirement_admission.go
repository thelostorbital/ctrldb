// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// Retained only by this session's original-key signing of privately collected
// evidence. Public receipts and independently signed payloads cannot create it.
type applicationRotationRetirementAdmission struct {
	envelope []byte
	value    hostoperation.ApplicationRotationRetirementEvidence
	accepted bool
}

func (a *applicationRotationRetirementAdmission) fresh(s *applicationRotationHostState, now time.Time) bool {
	if a == nil || s == nil || s.history == nil || s.recovery == nil || s.handover == nil || s.retirementCollected != nil || s.request.Review.Lifecycle == nil || s.request.Review.Lifecycle.RetirementMode != "lock-now" || s.request.Review.Lifecycle.GraceHours != 0 || !iamValidUTC(now) || now.Before(a.value.IssuedAt) || !now.Before(a.value.ValidUntil) {
		return false
	}
	var envelope hostoperation.ApplicationRotationRetirementEvidenceEnvelope
	raw, err := json.Marshal(a.value)
	if err != nil || !canonicalGrowthRecord(a.envelope, &envelope) || envelope.Schema != "HostApplicationRotationRetirementEvidenceEnvelopeV1" || !bytes.Equal(envelope.Evidence, raw) || !ed25519.Verify(s.public, hostoperation.ApplicationRotationRetirementEvidenceSigningBytes(raw), envelope.Signature) {
		return false
	}
	requestRaw, err := json.Marshal(s.request)
	if err != nil {
		return false
	}
	request, err := hostoperation.ParseApplicationRotationRequest(requestRaw, now)
	if err != nil || request.SHA256() != a.value.RequestSHA256 {
		return false
	}
	report, err := s.retainedHandover(now)
	if err != nil {
		return false
	}
	access, err := host.RenderProvisionedAccess(s.history.configuration)
	if err != nil {
		return false
	}
	storage, err := host.RenderProvisionedPBMStorage(s.history.configuration)
	return err == nil && a.value.MatchesHandover(request, *s.recovery, storage, access, s.history.receipt, report, now)
}

func (a *applicationRotationRetirementAdmission) matches(s *applicationRotationHostState, raw []byte, now time.Time) bool {
	return a.fresh(s, now) && !a.accepted && bytes.Equal(raw, a.envelope)
}
