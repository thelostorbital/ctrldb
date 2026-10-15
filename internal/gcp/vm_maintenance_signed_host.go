// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
)

var errVMMaintenanceSignedHost = errors.New("original signed maintenance host inspection unavailable; preserve owner and records")

// This is a read-only guest exchange under an owner supplied by the caller.
// It binds a newly signed request to the reviewed history, then independently
// refreshes project identity, OS Login profile and original numeric host key
// around one IAP/SSH inspection. No maintenance fence is created here.
func observeOriginalVMMaintenanceSignedHost(ctx context.Context, h *originalVMMaintenanceHistory, access hosttransport.Request, public ed25519.PublicKey, signed []byte, clock func() time.Time, read growthGuestReads) (hosttransport.MaintenanceAdmissionInspection, error) {
	fail := func() (hosttransport.MaintenanceAdmissionInspection, error) {
		return hosttransport.MaintenanceAdmissionInspection{}, errVMMaintenanceSignedHost
	}
	if ctx == nil || ctx.Err() != nil || h == nil || clock == nil || read.identity == nil || read.profile == nil || read.pin == nil || read.connect == nil || len(public) != ed25519.PublicKeySize {
		return fail()
	}
	public, signed = bytes.Clone(public), bytes.Clone(signed)
	started := clock().UTC()
	if !h.current(started) || !originalMaintenanceHostAccessMatches(h.basis, access, started) {
		return fail()
	}
	keySum := sha256.Sum256(public)
	if hex.EncodeToString(keySum[:]) != h.basis.boot.grant.SessionKeySHA256() || len(signed) == 0 || len(signed) > hostoperation.MaxMaintenanceEnvelopeBytes {
		return fail()
	}
	var envelope hostoperation.MaintenanceEnvelope
	if json.Unmarshal(signed, &envelope) != nil || envelope.Schema != "HostVMMaintenanceEnvelopeV1" || len(envelope.Signature) != ed25519.SignatureSize || !ed25519.Verify(public, hostoperation.MaintenanceSigningBytes(envelope.Request), envelope.Signature) {
		return fail()
	}
	canonical, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(canonical, signed) {
		return fail()
	}
	parsed, err := hostoperation.ParseMaintenanceRequest(envelope.Request, started)
	var request hostoperation.MaintenanceRequest
	review, reviewErr := json.Marshal(h.review)
	if err != nil || reviewErr != nil || json.Unmarshal(envelope.Request, &request) != nil || !bytes.Equal(request.Review, review) {
		return fail()
	}
	s := h.basis.source
	pinTarget := BootstrapHostKeyTarget{Account: s.inputs.Account, Project: s.inputs.Project, Zone: s.host.Zone, InstanceID: s.host.Instance.ID, Name: s.host.Instance.Name, Nonce: s.inputs.Nonce, CreatedAt: s.host.Instance.CreatedAt}
	until := started.Add(time.Minute)
	for _, bound := range []time.Time{access.ExpiresAt, request.ValidUntil, h.basis.recovery.validUntil} {
		if bound.Before(until) {
			until = bound
		}
	}
	if !started.Before(until) {
		return fail()
	}
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	last := started
	current := func() bool {
		now := clock().UTC()
		ok := ctx.Err() == nil && !now.Before(last) && now.Before(until) && h.current(now) && originalMaintenanceHostAccessMatches(h.basis, access, now)
		last = now
		return ok
	}
	number, err := read.identity(ctx)
	if err != nil || number != s.number || !current() {
		return fail()
	}
	profile, err := read.profile(ctx)
	if err != nil || !current() || !profile.FreshFor(pinTarget.Account, pinTarget.Project, last) || profile.Username() != access.User || profile.observedAt.Before(started) {
		return fail()
	}
	pin, err := read.pin(ctx, pinTarget)
	if err != nil || !current() || !pin.FreshFor(pinTarget, last) || pin.observedAt.Before(started) {
		return fail()
	}
	key, err := pin.PublicKey()
	if err != nil || !bytes.Equal(key.Marshal(), access.HostKey.Marshal()) {
		return fail()
	}
	conn, err := read.connect(ctx)
	if err != nil || conn == nil {
		if conn != nil {
			_ = conn.Close()
		}
		return fail()
	}
	if !current() || !pin.FreshFor(pinTarget, last) || !profile.FreshFor(pinTarget.Account, pinTarget.Project, last) {
		_ = conn.Close()
		return fail()
	}
	inspected, err := hosttransport.InspectMaintenanceAdmission(ctx, conn, access, h.basis.boot.grant, public, signed)
	if err != nil || !current() || inspected.ObservedAt().Before(started) || !inspected.Matches(h.basis.boot.grant, parsed.SHA256(), last) {
		return fail()
	}
	number, err = read.identity(ctx)
	if err != nil || number != s.number || !current() || !pin.FreshFor(pinTarget, last) || !profile.FreshFor(pinTarget.Account, pinTarget.Project, last) || !inspected.Matches(h.basis.boot.grant, parsed.SHA256(), last) {
		return fail()
	}
	return inspected, nil
}

func (c *ReadClient) readOriginalVMMaintenanceSignedHost(ctx context.Context, h *originalVMMaintenanceHistory, access hosttransport.Request, public ed25519.PublicKey, signed []byte) (hosttransport.MaintenanceAdmissionInspection, error) {
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || h == nil || !h.current(c.clock().UTC()) {
		return hosttransport.MaintenanceAdmissionInspection{}, errVMMaintenanceSignedHost
	}
	runtime, err := c.sdkRuntime(ctx)
	if err != nil {
		return hosttransport.MaintenanceAdmissionInspection{}, errVMMaintenanceSignedHost
	}
	s := h.basis.source
	return observeOriginalVMMaintenanceSignedHost(ctx, h, access, public, signed, c.clock, growthGuestReads{
		identity: func(ctx context.Context) (string, error) {
			identity, _, err := c.readSDKIdentity(ctx, runtime, commandContext{account: s.inputs.Account, project: s.inputs.Project})
			return identity.projectNumber, err
		},
		profile: func(ctx context.Context) (OSLoginIdentity, error) {
			return c.ObserveOSLoginProfile(ctx, s.inputs.Account, s.inputs.Project)
		},
		pin: func(ctx context.Context, t BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error) {
			return c.ObserveBootstrapHostKey(ctx, t)
		},
		connect: func(ctx context.Context) (net.Conn, error) {
			return c.boundary.startIAP(ctx, iapTarget{s.inputs.Account, s.inputs.Project, s.host.Zone, s.host.Instance.Name}, access.ExpiresAt)
		},
	})
}
