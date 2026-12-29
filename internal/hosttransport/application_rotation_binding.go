// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hosttransport

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

var errApplicationRotation = errors.New("application rotation session unavailable, expired or mismatched")

type applicationRotationBinding struct {
	access   Request
	public   ed25519.PublicKey
	signed   []byte
	parsed   hostoperation.ParsedApplicationRotationRequest
	request  hostoperation.ApplicationRotationRequest
	desired  host.AccessConfiguration
	original hostoperation.AccessReceipt
}

// The caller supplies independently checked original history. Snapshot mutable
// inputs before SSH; a signed review alone cannot select another deployment,
// profile, UUID, controller key or original access receipt.
func bindApplicationRotationRequest(access Request, grant *hostoperation.SignedBootAuthorization, desired host.AccessConfiguration, original hostoperation.AccessReceipt, public ed25519.PublicKey, signed []byte, now time.Time) (applicationRotationBinding, error) {
	fail := func() (applicationRotationBinding, error) {
		return applicationRotationBinding{}, errApplicationRotation
	}
	if now.IsZero() || now.Location() != time.UTC || grant == nil || access.ControlRead == nil || len(public) != ed25519.PublicKeySize || len(signed) == 0 || len(signed) > hostoperation.MaxApplicationRotationEnvelopeBytes || access.ExpiresAt.Location() != time.UTC || !now.Before(access.ExpiresAt) || access.ExpiresAt.Sub(now) > 5*time.Minute {
		return fail()
	}
	public, signed = bytes.Clone(public), bytes.Clone(signed)
	target := *access.ControlRead
	access.ControlRead = &target
	c := grant.Configuration()
	expected := ControlReadTarget{Control: c.Control, InstanceID: c.Resources.InstanceID, Instance: c.Resources.InstanceName, Zone: c.Resources.Zone, ServiceAccount: c.Resources.ServiceAccount}
	if target != expected || access.Stack != c.StackDirectory || access.ReleaseSHA256 != c.BundleSHA256 || access.SessionKeySHA256 != grant.SessionKeySHA256() || bootstrapDigest(public) != access.SessionKeySHA256 {
		return fail()
	}
	originalRaw, err := json.Marshal(original)
	original = hostoperation.AccessReceipt{}
	if err != nil || json.Unmarshal(originalRaw, &original) != nil {
		return fail()
	}
	var envelope hostoperation.ApplicationRotationEnvelope
	if !decodeMaintenanceTransport(signed, &envelope) || envelope.Schema != "HostApplicationRotationEnvelopeV1" || len(envelope.Signature) != ed25519.SignatureSize || !ed25519.Verify(public, hostoperation.ApplicationRotationSigningBytes(envelope.Request), envelope.Signature) {
		return fail()
	}
	parsed, err := hostoperation.ParseApplicationRotationRequest(envelope.Request, now)
	if err != nil {
		return fail()
	}
	var request hostoperation.ApplicationRotationRequest
	if !decodeMaintenanceTransport(envelope.Request, &request) {
		return fail()
	}
	v := request.Review
	if v.Environment != c.Control.Environment || !v.Observation.MatchesOriginal(grant, desired, original, v.CreatedAt.Add(-time.Minute), v.CreatedAt) || v.ApplyOperationID != original.Profiles[0].Identity.OperationID {
		return fail()
	}
	selected := false
	for i, p := range desired.Profiles() {
		if p.Name != v.Profile {
			continue
		}
		pair := v.Observation.Pairs[i]
		if v.Secret != p.Secret || (v.ActiveUser != p.User && v.ActiveUser != p.StandbyUser) || (v.StandbyUser != p.User && v.StandbyUser != p.StandbyUser) {
			return fail()
		}
		idle := pair.ConnectionsB
		if v.StandbyUser == p.User {
			idle = pair.ConnectionsA
		}
		if idle.Active != 0 || idle.Idle != 0 {
			return fail()
		}
		selected = true
	}
	if !selected {
		return fail()
	}
	return applicationRotationBinding{access, public, signed, parsed, request, desired, original}, nil
}
