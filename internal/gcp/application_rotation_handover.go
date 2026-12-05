// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func (s *applicationRotationHostState) restartAcknowledgement(raw []byte, now time.Time) (hostoperation.ApplicationRotationRestartAcknowledgement, error) {
	fail := func() (hostoperation.ApplicationRotationRestartAcknowledgement, error) {
		return hostoperation.ApplicationRotationRestartAcknowledgement{}, errApplicationHistory
	}
	if s == nil || s.published == nil || s.restart != nil {
		return fail()
	}
	if _, err := s.published.secretRequest(s.history, now); err != nil {
		return fail()
	}
	var publication applicationPublishedSecretRecord
	var envelope hostoperation.ApplicationRotationEnvelope
	if !canonicalGrowthRecord(s.published.data, &publication) || !canonicalGrowthRecord(s.signed, &envelope) {
		return fail()
	}
	request, err := hostoperation.ParseApplicationRotationRequest(envelope.Request, now)
	if err != nil || publication.RequestSHA256 != request.SHA256() {
		return fail()
	}
	ack, err := hostoperation.VerifyApplicationRotationRestartAcknowledgement(s.public, raw)
	if err != nil || !ack.MatchesPublication(request, publication.PublicationSHA256, publication.PublishedVersion, now) {
		return fail()
	}
	return ack, nil
}

func (s *applicationRotationHostState) handoverMatches(o hostoperation.ApplicationRotationHandoverObservation, started, completed, now time.Time) bool {
	if s == nil || s.history == nil || s.restart == nil || o.Acknowledgement != *s.restart || !s.publicationMatchesOwnedWrite(o.First, now) || o.Second != nil && !s.publicationMatchesOwnedWrite(*o.Second, now) {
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
	desired, err := host.RenderProvisionedAccess(s.history.configuration)
	return err == nil && o.MatchesOriginal(request, s.history.grant, desired, s.history.receipt, started, completed, now)
}

// This record can only be captured from an authenticated exchange. Its bytes
// outlive the sample freshness window, but never authorize a database mutation.
// Recovery preserves it; a new request, phase reset, or closed session clears it.
type applicationRotationHandoverRecord struct {
	data                         []byte
	digest                       string
	request                      string
	started, completed, accepted time.Time
}

func (s *applicationRotationHostState) retainHandover(o hostoperation.ApplicationRotationHandoverObservation, started, completed, now time.Time) error {
	s.handover = nil
	if !s.handoverMatches(o, started, completed, now) {
		return errApplicationHistory
	}
	if !o.Converged {
		return nil
	}
	data, err := json.Marshal(o)
	if err != nil || len(data) > 128*1024 {
		return errApplicationHistory
	}
	requestData, err := json.Marshal(s.request)
	if err != nil {
		return errApplicationHistory
	}
	s.handover = &applicationRotationHandoverRecord{data: data, digest: backupHash(data), request: backupHash(requestData), started: started, completed: completed, accepted: now}
	return nil
}

// Validate historical semantics at acceptance, while requiring the original
// request to remain current. Callers must separately check current host custody
// and gather fresh recovery, provider, and database evidence.
func (s *applicationRotationHostState) retainedHandover(now time.Time) (hostoperation.ApplicationRotationHandoverObservation, error) {
	fail := func() (hostoperation.ApplicationRotationHandoverObservation, error) {
		return hostoperation.ApplicationRotationHandoverObservation{}, errApplicationHistory
	}
	if s == nil || s.closed || s.history == nil || s.handover == nil {
		return fail()
	}
	r := s.handover
	if len(r.data) == 0 || len(r.data) > 128*1024 || backupHash(r.data) != r.digest || now.Before(r.accepted) {
		return fail()
	}
	var envelope hostoperation.ApplicationRotationEnvelope
	if !canonicalGrowthRecord(s.signed, &envelope) {
		return fail()
	}
	request, err := hostoperation.ParseApplicationRotationRequest(envelope.Request, now)
	requestData, marshalErr := json.Marshal(s.request)
	if err != nil || marshalErr != nil || request.SHA256() != r.request || backupHash(requestData) != r.request {
		return fail()
	}
	var observation hostoperation.ApplicationRotationHandoverObservation
	if !canonicalGrowthRecord(r.data, &observation) || !observation.Converged || observation.Second == nil {
		return fail()
	}
	desired, err := host.RenderProvisionedAccess(s.history.configuration)
	if err != nil || !observation.MatchesOriginal(request, s.history.grant, desired, s.history.receipt, r.started, r.completed, r.accepted) {
		return fail()
	}
	return observation, nil
}
