// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"time"
)

// ApplicationRotationHostEvidence records refreshed provider identity evidence.
// It cannot recreate a session, renew its certificate or authorize a mutation.
type ApplicationRotationHostEvidence struct{ data []byte }

func (o ApplicationRotationHostEvidence) JSON() []byte { return bytes.Clone(o.data) }
func (o ApplicationRotationHostEvidence) SHA256() string {
	if len(o.data) == 0 {
		return ""
	}
	return backupHash(o.data)
}

type applicationRotationHostEvidenceRecord struct {
	Schema, RequestSHA256, ProfileSHA256, HostKeySHA256    string
	PreviousValidUntil, StartedAt, CompletedAt, ValidUntil time.Time
}

func (s *applicationRotationHostState) evidenceUntil() time.Time {
	until := s.until
	for _, bound := range []time.Time{s.profile.validUntil, s.pin.validUntil} {
		if bound.Before(until) {
			until = bound
		}
	}
	return until
}

// RefreshHostEvidence re-reads the original numeric VM's pinned host key and
// exact OS Login identity before the previous observations expire. Both identity
// reads reach the provider. It sends no host command, changes no protocol stage,
// and extends neither the signed request nor the original certificate/review.
// Expiration, cancellation, drift or a lost channel permanently closes custody.
func (h *ApplicationRotationHost) RefreshHostEvidence(parent context.Context) (ApplicationRotationHostEvidence, error) {
	if h == nil || h.state == nil {
		return ApplicationRotationHostEvidence{}, errApplicationHistory
	}
	s := h.state
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func() (ApplicationRotationHostEvidence, error) { return ApplicationRotationHostEvidence{}, s.refuse() }
	if parent == nil || parent.Err() != nil || !s.current() || s.wire == nil || s.providerExpiry == nil || s.identity == nil || s.readProfile == nil || s.readPin == nil {
		return fail()
	}
	started, previousUntil := s.last, s.evidenceUntil()
	until := previousUntil
	if s.request.ValidUntil.Before(until) {
		until = s.request.ValidUntil
	}
	ctx, cancel := context.WithDeadline(s.ctx, until)
	defer cancel()
	stop := context.AfterFunc(parent, cancel)
	defer stop()
	current := func() bool {
		if parent.Err() != nil || ctx.Err() != nil || !s.current() {
			return false
		}
		_, err := s.wire.Challenge()
		now := s.clock().UTC()
		if err != nil || now.Before(s.last) || !now.Before(until) || parent.Err() != nil || ctx.Err() != nil {
			return false
		}
		s.last = now
		return true
	}
	reads := growthGuestReads{identity: s.identity, profile: s.readProfile, pin: s.readPin}
	profile, pin, err := readApplicationRotationHostEvidence(ctx, s.profile, s.pin, s.history.source.number, reads, s.clock, current)
	if err != nil || !current() {
		return fail()
	}
	bound := s.accessUntil
	for _, at := range []time.Time{profile.validUntil, pin.validUntil, s.request.ValidUntil} {
		if at.Before(bound) {
			bound = at
		}
	}
	request, err := json.Marshal(s.request)
	if err != nil {
		return fail()
	}
	record := applicationRotationHostEvidenceRecord{"ApplicationRotationHostEvidenceV1", backupHash(request), profile.SHA256(), backupHash(pin.public), previousUntil, started, s.last, bound}
	raw, err := json.Marshal(record)
	if err != nil || !current() || !s.providerExpiry.Stop() {
		return fail()
	}
	// A timer that already fired cannot be repaired by a fresh observation.
	s.profile, s.pin = profile, pin
	s.until = s.accessUntil
	for _, at := range []time.Time{profile.validUntil, pin.validUntil} {
		if at.Before(s.until) {
			s.until = at
		}
	}
	s.providerExpiry = time.AfterFunc(time.Until(s.evidenceUntil()), s.cancel)
	if !s.current() || !s.last.Before(bound) || parent.Err() != nil || ctx.Err() != nil {
		return fail()
	}
	return ApplicationRotationHostEvidence{data: raw}, nil
}

// Production uses only the readers retained during original admission. The
// guard checks original history, the live channel and prior evidence after
// every potentially slow read; no callback can install a new session or key.
func readApplicationRotationHostEvidence(ctx context.Context, previous OSLoginIdentity, pinned BootstrapHostKeyObservation, number string, read growthGuestReads, clock func() time.Time, current func() bool) (OSLoginIdentity, BootstrapHostKeyObservation, error) {
	fail := func() (OSLoginIdentity, BootstrapHostKeyObservation, error) {
		return OSLoginIdentity{}, BootstrapHostKeyObservation{}, errApplicationHistory
	}
	if ctx == nil || ctx.Err() != nil || read.identity == nil || read.profile == nil || read.pin == nil || clock == nil || current == nil || number == "" || !current() {
		return fail()
	}
	started, target := clock().UTC(), pinned.target
	last := started
	guard := func() bool {
		if !current() {
			return false
		}
		now := clock().UTC()
		if now.Before(last) || ctx.Err() != nil || !previous.FreshFor(target.Account, target.Project, now) || !pinned.FreshFor(target, now) {
			return false
		}
		last = now
		return true
	}
	if !guard() {
		return fail()
	}
	identity, err := read.identity(withFreshReads(ctx))
	if err != nil || identity != number || !guard() {
		return fail()
	}
	profile, err := read.profile(withFreshReads(ctx))
	if err != nil || !guard() || !profile.FreshFor(target.Account, target.Project, last) || profile.observedAt.Before(started) || profile.validUntil.After(profile.observedAt.Add(time.Minute)) || profile.digest != previous.digest || profile.userID != previous.userID || profile.username != previous.username || profile.uid != previous.uid || profile.gid != previous.gid {
		return fail()
	}
	pin, err := read.pin(withFreshReads(ctx), target)
	if err != nil || !guard() || !pin.FreshFor(target, last) || pin.observedAt.Before(started) || pin.validUntil.After(pin.observedAt.Add(time.Minute)) || !bytes.Equal(pin.public, pinned.public) {
		return fail()
	}
	identity, err = read.identity(withFreshReads(ctx))
	if err != nil || identity != number || !guard() || !profile.FreshFor(target.Account, target.Project, last) || !pin.FreshFor(target, last) {
		return fail()
	}
	return profile, pin, nil
}
