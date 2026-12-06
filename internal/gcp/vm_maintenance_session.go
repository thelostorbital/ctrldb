// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

var errVMMaintenanceSession = errors.New("original maintenance session incomplete; preserve ownership and journals")

// The callback is private controller code. It remains inside the supplied
// continuous-owner context; no live session escapes this call. Opening the
// challenge itself has no host effect. Command admission and durable command
// records are separate responsibilities of the controller callback.
func duringOriginalVMMaintenanceSession(parent context.Context, h *originalVMMaintenanceHistory, access hosttransport.Request, public ed25519.PublicKey, signed []byte, clock func() time.Time, read growthGuestReads, work func(context.Context, *hosttransport.MaintenanceSession) error) error {
	return duringOriginalVMMaintenanceStream(parent, h, access, public, signed, clock, read, work, false)
}

func duringOriginalVMMaintenanceResumeSession(parent context.Context, h *originalVMMaintenanceHistory, access hosttransport.Request, public ed25519.PublicKey, signed []byte, clock func() time.Time, read growthGuestReads, work func(context.Context, *hosttransport.MaintenanceSession) error) error {
	return duringOriginalVMMaintenanceStream(parent, h, access, public, signed, clock, read, work, true)
}

func duringOriginalVMMaintenanceStream(parent context.Context, h *originalVMMaintenanceHistory, access hosttransport.Request, public ed25519.PublicKey, signed []byte, clock func() time.Time, read growthGuestReads, work func(context.Context, *hosttransport.MaintenanceSession) error, resume bool) error {
	if parent == nil || parent.Err() != nil || h == nil || clock == nil || work == nil || read.identity == nil || read.profile == nil || read.pin == nil || read.connect == nil || len(public) != ed25519.PublicKeySize {
		return errVMMaintenanceSession
	}
	started := clock().UTC()
	public, signed = bytes.Clone(public), bytes.Clone(signed)
	if !h.current(started) || !h.review.PITREnabled || (resume && h.review.Action != "restart") || !originalMaintenanceAccessMatches(h.basis, access, started, vmmaintenance.MaxRestartDuration) || backupHash(public) != h.basis.boot.grant.SessionKeySHA256() || len(signed) == 0 || len(signed) > hostoperation.MaxMaintenanceEnvelopeBytes {
		return errVMMaintenanceSession
	}
	controlRead := *access.ControlRead
	access.ControlRead = &controlRead
	var envelope hostoperation.MaintenanceEnvelope
	var request hostoperation.MaintenanceRequest
	review, err := json.Marshal(h.review)
	if err != nil || !canonicalGrowthRecord(signed, &envelope) || envelope.Schema != "HostVMMaintenanceEnvelopeV1" || !ed25519.Verify(public, hostoperation.MaintenanceSigningBytes(envelope.Request), envelope.Signature) || !canonicalGrowthRecord(envelope.Request, &request) || !bytes.Equal(request.Review, review) {
		return errVMMaintenanceSession
	}
	if _, err := hostoperation.ParseMaintenanceRequest(envelope.Request, started); err != nil {
		return errVMMaintenanceSession
	}
	// The stream ends with the caller's deadline (the restart stage's 30
	// minutes, or the credential's expiry for a session alone). The login
	// certificate must be valid when the stream opens; an open stream may
	// outlive it (owner decision 2026-12-05).
	until, bounded := parent.Deadline()
	if !bounded || !started.Before(until) || until.After(started.Add(vmmaintenance.MaxRestartDuration)) {
		return errVMMaintenanceSession
	}
	until = until.UTC()
	for _, bound := range []time.Time{h.review.ValidUntil, h.basis.recovery.validUntil} {
		if bound.Before(until) {
			until = bound
		}
	}
	ctx, cancel := context.WithDeadline(parent, until)
	defer cancel()
	// Provider identity reads and SSH admission have their own short window.
	// Stopping this timer on success must not cancel the retained IAP stream.
	admitUntil := started.Add(time.Minute)
	if request.ValidUntil.Before(admitUntil) {
		admitUntil = request.ValidUntil
	}
	admit, stopAdmission := context.WithDeadline(ctx, admitUntil)
	defer stopAdmission()
	stopWatch := context.AfterFunc(admit, cancel)
	defer stopWatch()
	last := started
	current := func() bool {
		now := clock().UTC()
		ok := ctx.Err() == nil && !now.Before(last) && now.Before(until) && h.current(now)
		last = now
		return ok
	}
	s := h.basis.source
	target := BootstrapHostKeyTarget{Account: s.inputs.Account, Project: s.inputs.Project, Zone: s.host.Zone, InstanceID: s.host.Instance.ID, Name: s.host.Instance.Name, Nonce: s.inputs.Nonce, CreatedAt: s.host.Instance.CreatedAt}
	number, err := read.identity(admit)
	if err != nil || number != s.number || !current() || admit.Err() != nil {
		return errVMMaintenanceSession
	}
	profile, err := read.profile(admit)
	if err != nil || !current() || admit.Err() != nil || profile.observedAt.Before(started) || !profile.FreshFor(target.Account, target.Project, last) || profile.Username() != access.User {
		return errVMMaintenanceSession
	}
	pin, err := read.pin(admit, target)
	if err != nil || !current() || admit.Err() != nil || pin.observedAt.Before(started) || !pin.FreshFor(target, last) {
		return errVMMaintenanceSession
	}
	key, err := pin.PublicKey()
	if err != nil || !bytes.Equal(key.Marshal(), access.HostKey.Marshal()) {
		return errVMMaintenanceSession
	}
	conn, err := read.connect(ctx)
	if err != nil || conn == nil {
		if conn != nil {
			_ = conn.Close()
		}
		return errVMMaintenanceSession
	}
	if !current() || admit.Err() != nil || !pin.FreshFor(target, last) || !profile.FreshFor(target.Account, target.Project, last) {
		_ = conn.Close()
		return errVMMaintenanceSession
	}
	open := hosttransport.OpenMaintenance
	if resume {
		open = hosttransport.OpenMaintenanceResume
	}
	// The certificate authenticates the connection: it must still be valid
	// when the stream opens.
	if !originalMaintenanceAccessMatches(h.basis, access, clock().UTC(), vmmaintenance.MaxRestartDuration) {
		_ = conn.Close()
		return errVMMaintenanceSession
	}
	wire, err := open(ctx, conn, access, h.basis.boot.grant, public, signed, until)
	if err != nil {
		return errVMMaintenanceSession
	}
	defer func() { _ = wire.Close() }()
	number, err = read.identity(admit)
	if err != nil || number != s.number || !current() || admit.Err() != nil || !pin.FreshFor(target, last) || !profile.FreshFor(target.Account, target.Project, last) || !last.Before(request.ValidUntil) || !stopWatch() {
		return errVMMaintenanceSession
	}
	stopAdmission()
	if ctx.Err() != nil || work(ctx, wire) != nil || !current() {
		return errVMMaintenanceSession
	}
	return nil
}

func (c *ReadClient) duringOriginalVMMaintenanceSession(ctx context.Context, h *originalVMMaintenanceHistory, access hosttransport.Request, public ed25519.PublicKey, signed []byte, work func(context.Context, *hosttransport.MaintenanceSession) error) error {
	return c.duringOriginalVMMaintenanceStream(ctx, h, access, public, signed, work, false)
}

func (c *ReadClient) duringOriginalVMMaintenanceResumeSession(ctx context.Context, h *originalVMMaintenanceHistory, access hosttransport.Request, public ed25519.PublicKey, signed []byte, work func(context.Context, *hosttransport.MaintenanceSession) error) error {
	return c.duringOriginalVMMaintenanceStream(ctx, h, access, public, signed, work, true)
}

func (c *ReadClient) duringOriginalVMMaintenanceStream(ctx context.Context, h *originalVMMaintenanceHistory, access hosttransport.Request, public ed25519.PublicKey, signed []byte, work func(context.Context, *hosttransport.MaintenanceSession) error, resume bool) error {
	if c == nil || c.boundary == nil || c.clock == nil || h == nil || ctx == nil || ctx.Err() != nil || !h.current(c.clock().UTC()) {
		return errVMMaintenanceSession
	}
	s := h.basis.source
	return duringOriginalVMMaintenanceStream(ctx, h, access, public, signed, c.clock, growthGuestReads{
		identity: func(ctx context.Context) (string, error) {
			identity, err := c.readSDKIdentity(ctx, commandContext{account: s.inputs.Account, project: s.inputs.Project})
			return identity.projectNumber, err
		},
		profile: func(ctx context.Context) (OSLoginIdentity, error) {
			return c.ObserveOSLoginProfile(ctx, s.inputs.Account, s.inputs.Project)
		},
		pin: func(ctx context.Context, t BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error) {
			return c.ObserveBootstrapHostKey(ctx, t)
		},
		connect: func(ctx context.Context) (net.Conn, error) {
			// The tunnel lives as long as the stream (its context deadline).
			until, bounded := ctx.Deadline()
			if !bounded {
				return nil, errVMMaintenanceSession
			}
			return c.boundary.startIAP(ctx, iapTarget{s.inputs.Account, s.inputs.Project, s.host.Zone, s.host.Instance.Name}, until.UTC())
		},
	}, work, resume)
}
