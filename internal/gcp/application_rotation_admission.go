// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// Only the retained collector/signer creates this provenance. A signed public
// envelope or a saved receipt cannot reconstruct it. Host acceptance is a
// separate step and confers no write authority on its own.
type applicationRotationAdmission struct {
	session  *applicationRotationHostState
	value    hostoperation.ApplicationRotationControllerEvidence
	recovery hostoperation.ApplicationRotationRecoveryObservation
	envelope []byte
	accepted bool
}

func (a *applicationRotationAdmission) fresh(s *applicationRotationHostState, now time.Time) bool {
	if a == nil || s == nil || a.session != s || s.rotationAdmission != a || s.history == nil || s.closed {
		return false
	}
	var envelope hostoperation.ApplicationRotationEnvelope
	if !canonicalGrowthRecord(s.signed, &envelope) {
		return false
	}
	request, err := hostoperation.ParseApplicationRotationRequest(envelope.Request, now)
	if err != nil {
		return false
	}
	access, err := host.RenderProvisionedAccess(s.history.configuration)
	if err != nil {
		return false
	}
	storage, err := host.RenderProvisionedPBMStorage(s.history.configuration)
	return err == nil && a.value.MatchesOriginal(request, a.recovery, storage, access, s.history.receipt, now)
}

func (a *applicationRotationAdmission) matches(s *applicationRotationHostState, payload []byte, now time.Time) bool {
	if !a.fresh(s, now) || a.accepted || s.recovery == nil || *s.recovery != a.recovery || !bytes.Equal(payload, a.envelope) {
		return false
	}
	var envelope hostoperation.ApplicationRotationEvidenceEnvelope
	raw, err := json.Marshal(a.value)
	return err == nil && canonicalGrowthRecord(a.envelope, &envelope) && bytes.Equal(raw, envelope.Evidence)
}
