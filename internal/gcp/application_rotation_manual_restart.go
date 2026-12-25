// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"crypto"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/controllerkey"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// SignManualRestart signs explicit operator testimony that consumers restarted
// using selectedVersion at restartedAt. The caller must obtain that confirmation;
// this method neither restarts consumers nor observes their configuration. The
// exact numeric version must match this session's authenticated publication.
// Submit the result through restart-acknowledgement before observing handover.
// This grants no retirement authority and is not a rollback operation.
// Signing is consumed once per publication inspection, including on failure.
// The signer must not call back into this session, whose gate remains held.
func (h *ApplicationRotationHost) SignManualRestart(parent context.Context, selectedVersion string, restartedAt time.Time, key crypto.Signer) ([]byte, error) {
	if h == nil || h.state == nil {
		return nil, errApplicationHistory
	}
	s := h.state
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func() ([]byte, error) { return nil, s.refuse() }
	if parent == nil || parent.Err() != nil || !s.current() || s.wire == nil || s.published == nil || s.restart != nil || s.restartSignedFor == s.published.digest {
		return fail()
	}
	s.restartSignedFor = s.published.digest
	if _, err := s.published.secretRequest(s.history, s.last); err != nil {
		return fail()
	}
	var publication applicationPublishedSecretRecord
	var envelope hostoperation.ApplicationRotationEnvelope
	if !canonicalGrowthRecord(s.published.data, &publication) || !canonicalGrowthRecord(s.signed, &envelope) || selectedVersion != publication.PublishedVersion.Version {
		return fail()
	}
	request, err := hostoperation.ParseApplicationRotationRequest(envelope.Request, s.last)
	if err != nil || publication.RequestSHA256 != request.SHA256() {
		return fail()
	}
	until := s.last.Add(30 * time.Second)
	for _, limit := range []time.Time{s.until, s.request.ValidUntil} {
		if limit.Before(until) {
			until = limit
		}
	}
	ack := hostoperation.ApplicationRotationRestartAcknowledgement{
		Schema: "HostApplicationRotationRestartAcknowledgementV1", RequestSHA256: request.SHA256(),
		PublicationSHA256: publication.PublicationSHA256, PublishedVersion: publication.PublishedVersion,
		RestartedAt: restartedAt, IssuedAt: s.last, ValidUntil: until,
	}
	ctx, cancel := context.WithDeadline(s.ctx, until)
	defer cancel()
	stop := context.AfterFunc(parent, cancel)
	defer stop()
	current := func() bool {
		if parent.Err() != nil || ctx.Err() != nil || !s.current() || !ack.MatchesPublication(request, publication.PublicationSHA256, publication.PublishedVersion, s.last) {
			return false
		}
		if _, err := s.wire.Challenge(); err != nil {
			return false
		}
		_, err := s.published.secretRequest(s.history, s.last)
		return err == nil && parent.Err() == nil && ctx.Err() == nil && s.current() && ack.MatchesPublication(request, publication.PublicationSHA256, publication.PublishedVersion, s.last)
	}
	if !current() {
		return fail()
	}
	raw, err := json.Marshal(ack)
	if err != nil {
		return fail()
	}
	signature, err := controllerkey.Sign(key, s.history.grant.SessionKeySHA256(), hostoperation.ApplicationRotationRestartSigningBytes(raw))
	if err != nil || !current() {
		return fail()
	}
	result, err := json.Marshal(hostoperation.ApplicationRotationRestartEnvelope{Schema: "HostApplicationRotationRestartEnvelopeV1", Acknowledgement: raw, Signature: signature})
	if err != nil || len(result) > hostoperation.MaxApplicationRotationRestartBytes || !current() {
		return fail()
	}
	if _, err := s.restartAcknowledgement(result, s.last); err != nil || !current() {
		return fail()
	}
	return result, nil
}
