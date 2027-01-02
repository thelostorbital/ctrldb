// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"net"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
)

func applicationHistoryCurrent(h *ApplicationHistory) bool {
	return h != nil && h.source != nil && h.grant != nil && h.source.unchanged() && backupHash(h.data) == h.digest
}

func applicationHistoryAccessMatches(h *ApplicationHistory, a hosttransport.Request, now time.Time) bool {
	if !applicationHistoryCurrent(h) || a.HostKey == nil || a.Signer == nil || a.ControlRead == nil || !iamValidUTC(now) || !iamValidUTC(a.ExpiresAt) || !now.Before(a.ExpiresAt) || a.ExpiresAt.Sub(now) > 5*time.Minute {
		return false
	}
	c := h.grant.Configuration()
	expected := hosttransport.ControlReadTarget{Control: c.Control, InstanceID: c.Resources.InstanceID, Instance: c.Resources.InstanceName, Zone: c.Resources.Zone, ServiceAccount: c.Resources.ServiceAccount}
	return *a.ControlRead == expected && a.SessionKeySHA256 == h.grant.SessionKeySHA256() && a.Stack == c.StackDirectory && a.ReleaseSHA256 == c.BundleSHA256
}

func observeOriginalApplicationUsers(ctx context.Context, h *ApplicationHistory, access hosttransport.Request, clock func() time.Time, read growthGuestReads) (hosttransport.ApplicationUsersInspection, error) {
	fail := func() (hosttransport.ApplicationUsersInspection, error) {
		return hosttransport.ApplicationUsersInspection{}, errApplicationHistory
	}
	if ctx == nil || ctx.Err() != nil || clock == nil || read.identity == nil || read.profile == nil || read.pin == nil || read.connect == nil {
		return fail()
	}
	started := clock().UTC()
	if !applicationHistoryAccessMatches(h, access, started) {
		return fail()
	}
	target := *access.ControlRead
	access.ControlRead = &target
	hostKey := bytes.Clone(access.HostKey.Marshal())
	desired, err := host.RenderProvisionedAccess(h.configuration)
	if err != nil {
		return fail()
	}
	s := h.source
	pinTarget := BootstrapHostKeyTarget{Account: s.inputs.Account, Project: s.inputs.Project, Zone: s.host.Zone, InstanceID: s.host.Instance.ID, Name: s.host.Instance.Name, Nonce: s.inputs.Nonce, CreatedAt: s.host.Instance.CreatedAt}
	until := started.Add(time.Minute)
	if access.ExpiresAt.Before(until) {
		until = access.ExpiresAt
	}
	ctx, cancel := context.WithDeadline(withFreshReads(ctx), until)
	defer cancel()
	last := started
	current := func() bool {
		now := clock().UTC()
		ok := ctx.Err() == nil && !now.Before(last) && now.Before(until) && applicationHistoryAccessMatches(h, access, now)
		last = now
		return ok
	}
	number, err := read.identity(ctx)
	if err != nil || number != s.number || !current() {
		return fail()
	}
	profile, err := read.profile(ctx)
	if err != nil || !current() || !profile.FreshFor(s.inputs.Account, s.inputs.Project, last) || profile.Username() != access.User || profile.observedAt.Before(started) {
		return fail()
	}
	pin, err := read.pin(ctx, pinTarget)
	if err != nil || !current() || !pin.FreshFor(pinTarget, last) || pin.observedAt.Before(started) {
		return fail()
	}
	key, err := pin.PublicKey()
	if err != nil || !bytes.Equal(key.Marshal(), hostKey) {
		return fail()
	}
	access.HostKey = key
	// Returned evidence cannot outlive the provider pin or login profile used
	// to authenticate this exchange, even when the SSH credential lasts longer.
	for _, bound := range []time.Time{pin.validUntil, profile.validUntil} {
		if bound.Before(until) {
			until = bound
		}
	}
	if !last.Before(until) {
		return fail()
	}
	access.ExpiresAt = until
	ctx, cancelExchange := context.WithDeadline(ctx, until)
	defer cancelExchange()
	conn, err := read.connect(ctx)
	if err != nil || conn == nil {
		if conn != nil {
			_ = conn.Close()
		}
		return fail()
	}
	if !current() || !pin.FreshFor(pinTarget, last) || !profile.FreshFor(s.inputs.Account, s.inputs.Project, last) {
		_ = conn.Close()
		return fail()
	}
	result, err := hosttransport.InspectApplicationUsers(ctx, conn, access, h.grant, desired, h.receipt)
	if err != nil || !current() || result.ObservedAt().Before(started) || !result.Matches(h.grant, desired, h.receipt, last) {
		return fail()
	}
	number, err = read.identity(ctx)
	if err != nil || number != s.number || !current() || !pin.FreshFor(pinTarget, last) || !profile.FreshFor(s.inputs.Account, s.inputs.Project, last) || !result.Matches(h.grant, desired, h.receipt, last) {
		return fail()
	}
	return result, nil
}

// ObserveOriginalApplicationUsers runs the installed inspection through fresh
// project, OS Login and original numeric host-key checks. The caller supplies
// already approved/journaled SSH access; this method issues no credential or
// mutation grant. Local history is rechecked after the authenticated exchange.
func (c *ReadClient) ObserveOriginalApplicationUsers(ctx context.Context, h *ApplicationHistory, access hosttransport.Request) (hosttransport.ApplicationUsersInspection, error) {
	fail := func() (hosttransport.ApplicationUsersInspection, error) {
		return hosttransport.ApplicationUsersInspection{}, errApplicationHistory
	}
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || !applicationHistoryAccessMatches(h, access, c.clock().UTC()) {
		return fail()
	}
	ctx = withFreshReads(ctx)
	s := h.source
	return observeOriginalApplicationUsers(ctx, h, access, c.clock, growthGuestReads{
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
			return c.boundary.startIAP(ctx, iapTarget{s.inputs.Account, s.inputs.Project, s.host.Zone, s.host.Instance.Name}, access.ExpiresAt)
		},
	})
}
