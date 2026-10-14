// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
)

func growthGuestRequest(b *diskGrowthBasis, a control.DeploymentApproval, expires, now time.Time) (hosttransport.VolumeGrowthRequest, BootstrapHostKeyTarget, error) {
	fail := func() (hosttransport.VolumeGrowthRequest, BootstrapHostKeyTarget, error) {
		return hosttransport.VolumeGrowthRequest{}, BootstrapHostKeyTarget{}, errDiskResize
	}
	if !b.matchesApproval(a, now) || !iamValidUTC(expires) || expires.Nanosecond() != 0 || !now.Before(expires) || expires.Sub(now) > 5*time.Minute || expires.After(a.ValidUntil()) {
		return fail()
	}
	r, err := a.ReviewedDiskGrowth()
	if err != nil {
		return fail()
	}
	s := b.source
	verified := s.receipt
	verified.Schema = "HostVolumeVerifiedV1"
	if !s.volume.ExpiresAt.Before(now) || !hosttransport.ValidHistoricalVolume(s.volume, s.receipt, verified) {
		return fail()
	}
	request := hosttransport.VolumeGrowthRequest{Schema: "HostVolumeGrowthRequestV1", OperationID: r.OperationID, OriginalRequest: s.volume, OriginalReceipt: s.receipt, OldSizeBytes: r.OldSizeGiB << 30, NewSizeBytes: r.NewSizeGiB << 30, ExpiresAt: expires}
	pin := BootstrapHostKeyTarget{Account: s.inputs.Account, Project: s.inputs.Project, Zone: s.host.Zone, InstanceID: s.host.Instance.ID, Name: s.host.Instance.Name, Nonce: s.inputs.Nonce, CreatedAt: s.host.Instance.CreatedAt}
	return request, pin, nil
}

type diskGrowthGuestInspection struct {
	request                hosttransport.VolumeGrowthRequest
	inspection             hosttransport.VolumeGrowthInspection
	approvalSHA, sourceSHA string
	observedAt, validUntil time.Time
	document               []byte
}

func (v diskGrowthGuestInspection) JSON() []byte { return bytes.Clone(v.document) }
func (v diskGrowthGuestInspection) matches(b *diskGrowthBasis, a control.DeploymentApproval, now time.Time) bool {
	if !b.matchesApproval(a, now) || len(v.document) == 0 || v.approvalSHA != a.Scope().EnvelopeSHA256 || v.sourceSHA != b.sourceSHA || now.Before(v.observedAt) || !now.Before(v.validUntil) {
		return false
	}
	request, _, err := growthGuestRequest(b, a, v.request.ExpiresAt, now)
	return err == nil && request == v.request && v.inspection.Matches(request, now)
}

type growthGuestReads struct {
	identity func(context.Context) (string, error)
	profile  func(context.Context) (OSLoginIdentity, error)
	pin      func(context.Context, BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error)
	connect  func(context.Context) (net.Conn, error)
}

// The caller supplies an already issued, journaled SSH credential. This reader
// issues no certificate, writes no guest intent and cannot grow the filesystem.
// Original VM custody and fresh provider pin/profile checks precede IAP/SSH.
func observeGrowthGuest(ctx context.Context, b *diskGrowthBasis, a control.DeploymentApproval, access hosttransport.Request, clock func() time.Time, read growthGuestReads) (diskGrowthGuestInspection, error) {
	fail := func() (diskGrowthGuestInspection, error) {
		return diskGrowthGuestInspection{}, errDiskResize
	}
	if ctx == nil || ctx.Err() != nil || clock == nil || read.identity == nil || read.profile == nil || read.pin == nil || read.connect == nil || access.HostKey == nil || access.Signer == nil {
		return fail()
	}
	started := clock().UTC()
	request, pinTarget, err := growthGuestRequest(b, a, access.ExpiresAt, started)
	if err != nil || access.Stack != b.source.inputs.StackDirectory || access.ReleaseSHA256 != b.source.inputs.Executor.BundleSHA256 {
		return fail()
	}
	until := started.Add(time.Minute)
	if access.ExpiresAt.Before(until) {
		until = access.ExpiresAt
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	last := started
	current := func() bool {
		now := clock().UTC()
		ok := ctx.Err() == nil && !now.Before(last) && now.Before(until) && b.matchesApproval(a, now)
		last = now
		return ok
	}
	number, err := read.identity(ctx)
	if err != nil || number != b.source.number || !current() {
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
	inspected, err := hosttransport.InspectVolumeGrowth(ctx, conn, access, request)
	if err != nil || !current() || inspected.ObservedAt().Before(started) || !inspected.Matches(request, last) {
		return fail()
	}
	number, err = read.identity(ctx)
	if err != nil || number != b.source.number || !current() || !pin.FreshFor(pinTarget, last) || !profile.FreshFor(pinTarget.Account, pinTarget.Project, last) || !inspected.Matches(request, last) {
		return fail()
	}
	for _, expiry := range []time.Time{pin.validUntil, profile.validUntil, inspected.ValidUntil()} {
		if expiry.Before(until) {
			until = expiry
		}
	}
	document, err := json.Marshal(struct {
		Schema, ApprovalSHA256, SourceSHA256, ProfileSHA256, HostKeySHA256 string
		PinTarget                                                          BootstrapHostKeyTarget
		Guest                                                              json.RawMessage
		ObservedAt, ValidUntil                                             time.Time
	}{"DiskGrowthGuestInspectionV1", a.Scope().EnvelopeSHA256, b.sourceSHA, profile.SHA256(), backupHash(key.Marshal()), pinTarget, inspected.JSON(), started, until})
	if err != nil || !current() || !last.Before(until) {
		return fail()
	}
	return diskGrowthGuestInspection{request, inspected, a.Scope().EnvelopeSHA256, b.sourceSHA, started, until, document}, nil
}

func (c *ReadClient) readDiskGrowthGuest(ctx context.Context, b *diskGrowthBasis, a control.DeploymentApproval, access hosttransport.Request) (diskGrowthGuestInspection, error) {
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || !b.matchesApproval(a, c.clock().UTC()) {
		return diskGrowthGuestInspection{}, errDiskResize
	}
	runtime, err := c.sdkRuntime(ctx)
	if err != nil {
		return diskGrowthGuestInspection{}, err
	}
	s := b.source
	return observeGrowthGuest(ctx, b, a, access, c.clock, growthGuestReads{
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
