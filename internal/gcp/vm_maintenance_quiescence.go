// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hosttransport"
)

var errVMMaintenanceQuiescence = errors.New("VM maintenance requires a fresh authenticated host and complete scheduled-backup ledger")

// This read-only input can populate a review's service-evidence digest. It is
// not a stop permit: after approval the controller must own the cloud lock and
// repeat the observation immediately before the host writes its fence.
type originalVMMaintenanceQuiescence struct {
	inspection             hosttransport.AutomationQuiescenceInspection
	sourceSHA, recoverySHA string
	observedAt, validUntil time.Time
	document               []byte
	documentSHA            string
	inspectionSHA          string
}

func (v originalVMMaintenanceQuiescence) JSON() []byte { return bytes.Clone(v.document) }
func (v originalVMMaintenanceQuiescence) RecordsSHA256() string {
	return v.inspection.RecordsSHA256()
}
func (v originalVMMaintenanceQuiescence) current(b *diskGrowthBasis, now time.Time) bool {
	return b != nil && b.current(now) && len(v.document) > 0 && backupHash(v.document) == v.documentSHA &&
		backupHash(v.inspection.JSON()) == v.inspectionSHA &&
		v.sourceSHA == b.sourceSHA && v.recoverySHA == b.recovery.digest &&
		!now.Before(v.observedAt) && now.Before(v.validUntil) && !v.validUntil.After(b.recovery.validUntil) &&
		v.inspection.CompletedRuns() > 0 && v.inspection.Matches(b.boot.grant, b.boot.storage.SHA256(), now)
}

func observeOriginalVMMaintenanceQuiescence(ctx context.Context, b *diskGrowthBasis, access hosttransport.Request, clock func() time.Time, read growthGuestReads) (originalVMMaintenanceQuiescence, error) {
	fail := func(stage string) (originalVMMaintenanceQuiescence, error) {
		return originalVMMaintenanceQuiescence{}, refusalError{errVMMaintenanceQuiescence, stage}
	}
	if ctx == nil || ctx.Err() != nil || b == nil || clock == nil || read.identity == nil || read.profile == nil || read.pin == nil || read.connect == nil || access.HostKey == nil || access.Signer == nil {
		return fail("inputs")
	}
	started := clock().UTC()
	if !b.current(started) {
		return fail("history")
	}
	cfg := b.boot.grant.Configuration()
	controlRead := hosttransport.ControlReadTarget{Control: cfg.Control, InstanceID: b.source.host.Instance.ID, Instance: b.source.host.Instance.Name, Zone: b.source.host.Zone, ServiceAccount: cfg.Resources.ServiceAccount}
	if !iamValidUTC(access.ExpiresAt) || access.ExpiresAt.Nanosecond() != 0 || !started.Before(access.ExpiresAt) || access.ExpiresAt.Sub(started) > 5*time.Minute ||
		!controlRead.Valid() || access.ControlRead == nil || *access.ControlRead != controlRead ||
		access.SessionKeySHA256 != b.boot.grant.SessionKeySHA256() || access.Stack != b.source.inputs.StackDirectory || access.ReleaseSHA256 != b.source.inputs.Executor.BundleSHA256 {
		return fail("access")
	}
	s := b.source
	pinTarget := BootstrapHostKeyTarget{Account: s.inputs.Account, Project: s.inputs.Project, Zone: s.host.Zone, InstanceID: s.host.Instance.ID, Name: s.host.Instance.Name, Nonce: s.inputs.Nonce, CreatedAt: s.host.Instance.CreatedAt}
	until := started.Add(time.Minute)
	for _, bound := range []time.Time{access.ExpiresAt, b.recovery.validUntil} {
		if bound.Before(until) {
			until = bound
		}
	}
	if !started.Before(until) {
		return fail("window")
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	last := started
	current := func() bool {
		now := clock().UTC()
		ok := ctx.Err() == nil && !now.Before(last) && now.Before(until) && b.current(now)
		last = now
		return ok
	}
	number, err := read.identity(ctx)
	if err != nil || number != s.number || !current() {
		return fail("identity")
	}
	profile, err := read.profile(ctx)
	if err != nil || !current() || !profile.FreshFor(pinTarget.Account, pinTarget.Project, last) || profile.Username() != access.User || profile.observedAt.Before(started) {
		return fail("OS Login profile")
	}
	pin, err := read.pin(ctx, pinTarget)
	if err != nil || !current() || !pin.FreshFor(pinTarget, last) || pin.observedAt.Before(started) {
		return fail("host key")
	}
	key, err := pin.PublicKey()
	if err != nil || !bytes.Equal(key.Marshal(), access.HostKey.Marshal()) {
		return fail("host key")
	}
	conn, err := read.connect(ctx)
	if err != nil || conn == nil {
		if conn != nil {
			_ = conn.Close()
		}
		return fail("connect")
	}
	if !current() || !pin.FreshFor(pinTarget, last) || !profile.FreshFor(pinTarget.Account, pinTarget.Project, last) {
		_ = conn.Close()
		return fail("evidence after connect")
	}
	inspected, err := hosttransport.InspectAutomationQuiescence(ctx, conn, access, b.boot.grant, b.boot.storage.SHA256())
	if err != nil {
		return fail(quiescenceInspectionStage(err))
	}
	if !current() || inspected.ObservedAt().Before(started) || !inspected.Matches(b.boot.grant, b.boot.storage.SHA256(), last) || inspected.CompletedRuns() < 1 {
		return fail("inspection evidence")
	}
	number, err = read.identity(ctx)
	if err != nil || number != s.number || !current() || !pin.FreshFor(pinTarget, last) || !profile.FreshFor(pinTarget.Account, pinTarget.Project, last) || !inspected.Matches(b.boot.grant, b.boot.storage.SHA256(), last) {
		return fail("identity after inspection")
	}
	for _, bound := range []time.Time{pin.validUntil, profile.validUntil, inspected.ValidUntil()} {
		if bound.Before(until) {
			until = bound
		}
	}
	document, err := json.Marshal(struct {
		Schema, SourceSHA256, RecoverySHA256, ProfileSHA256, HostKeySHA256 string
		PinTarget                                                          BootstrapHostKeyTarget
		Guest                                                              json.RawMessage
		ObservedAt, ValidUntil                                             time.Time
	}{"OriginalVMMaintenanceQuiescenceV1", b.sourceSHA, b.recovery.digest, profile.SHA256(), backupHash(key.Marshal()), pinTarget, inspected.JSON(), started, until})
	if err != nil || !current() || !last.Before(until) {
		return fail("document")
	}
	result := originalVMMaintenanceQuiescence{
		inspection: inspected, sourceSHA: b.sourceSHA, recoverySHA: b.recovery.digest,
		observedAt: started, validUntil: until, document: document, documentSHA: backupHash(document), inspectionSHA: backupHash(inspected.JSON()),
	}
	if !result.current(b, clock().UTC()) {
		return fail("result")
	}
	return result, nil
}

// quiescenceInspectionStage names the transport and host checks that refused
// an automation quiescence inspection, by number only.
func quiescenceInspectionStage(err error) string {
	var step hosttransport.AutomationQuiescenceStepError
	if !errors.As(err, &step) {
		return "inspection"
	}
	stage := fmt.Sprintf("inspection > transport step %d", step.Step)
	if step.HostStep > 0 {
		stage += fmt.Sprintf(" > host step %d", step.HostStep)
	}
	return stage
}

func (c *ReadClient) readOriginalVMMaintenanceQuiescence(ctx context.Context, b *diskGrowthBasis, access hosttransport.Request) (originalVMMaintenanceQuiescence, error) {
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || b == nil || !b.current(c.clock().UTC()) {
		return originalVMMaintenanceQuiescence{}, errVMMaintenanceQuiescence
	}
	s := b.source
	return observeOriginalVMMaintenanceQuiescence(ctx, b, access, c.clock, growthGuestReads{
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
