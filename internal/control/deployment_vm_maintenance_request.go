// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"context"
	"crypto"
	"encoding/json"
	"strconv"
	"time"

	"github.com/thelostorbital/ctrldb/internal/controllerkey"
	"github.com/thelostorbital/ctrldb/internal/hostlock"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// VMMaintenanceHostRequest observes the active owner and serializes its exact
// reviewed acquisition for fresh native host checks. It does not dispatch work,
// authenticate a target, establish resource custody or acquire host exclusion.
// Callers must retain this owner through all stages, including both halves of a
// restart. The host independently verifies the original enrollment and lock.
func (b *DeploymentOwnership) VMMaintenanceHostRequest(ctx context.Context, a DeploymentApproval) ([]byte, error) {
	return b.vmMaintenanceHostRequest(ctx, a, false)
}

// newest serializes the owner's newest verified renewal (Newest) instead of
// observing again, so it makes no actor or provider request. The request is
// bounded by that renewal's own expiry.
func (b *DeploymentOwnership) vmMaintenanceHostRequest(ctx context.Context, a DeploymentApproval, newest bool) ([]byte, error) {
	fail := func() ([]byte, error) {
		return nil, invalidBootstrapRecord("VM maintenance host request requires current reviewed owner")
	}
	if b == nil || b.clock == nil || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	if _, err := a.ReviewedVMMaintenance(); err != nil {
		return fail()
	}
	b.mu.Lock()
	matched := !b.lost && b.scope == a.Scope()
	b.mu.Unlock()
	if !matched || !a.ValidAt(b.clock().UTC()) {
		return fail()
	}
	var e OwnershipEvidence
	var err error
	if newest {
		var held bool
		if e, held = b.Newest(); !held {
			return fail()
		}
	} else {
		e, err = b.Observe(ctx)
	}
	now := b.clock().UTC()
	if err != nil || ctx.Err() != nil || !e.FreshAt(now) || !a.ValidAt(now) || !matchesDeploymentScope(e.handle.Record, a.Scope()) {
		return fail()
	}
	held, err := hostlock.ParseHeld(e.handle.Bytes, a.record.Project, a.record.Environment, now)
	if err != nil {
		return fail()
	}
	until := now.Add(hostoperation.MaintenanceRequestLifetime)
	for _, limit := range []time.Time{e.ValidUntil(), a.ValidUntil(), held.ValidUntil()} {
		if limit.Before(until) {
			until = limit
		}
	}
	request := hostoperation.MaintenanceRequest{Schema: "HostVMMaintenanceRequestV1", Review: a.PlanJSON(), ApprovalSHA256: a.record.ApprovalSHA256, AcquisitionSHA256: held.AcquisitionSHA256(), Lock: append([]byte(nil), e.handle.Bytes...), LockGeneration: strconv.FormatUint(e.handle.Descriptor.Generation, 10), IssuedAt: now, ValidUntil: until}
	raw, err := json.Marshal(request)
	if err != nil {
		return fail()
	}
	if _, err := hostoperation.ParseMaintenanceRequest(raw, b.clock().UTC()); err != nil || ctx.Err() != nil {
		return fail()
	}
	b.mu.Lock()
	matched = !b.lost && b.scope == a.Scope()
	b.mu.Unlock()
	if !matched {
		return fail()
	}
	return raw, nil
}

// SignedVMMaintenanceHostRequest uses the original enrolled controller key to
// authenticate a fresh owner observation. The expected pin comes from the
// original enrollment, independently of the signer supplied here. A
// signed envelope still requires live host-side owner and resource checks.
func (b *DeploymentOwnership) SignedVMMaintenanceHostRequest(ctx context.Context, a DeploymentApproval, key crypto.Signer, expectedPin string) ([]byte, error) {
	return b.signedVMMaintenanceHostRequest(ctx, a, key, expectedPin, false)
}

// SignedNewestVMMaintenanceHostRequest signs a request built from the owner's
// newest verified renewal without observing again. A session's first request
// is signed after its admission, whose host evidence lasts at most 30 s; a
// renewal at live provider speed (10–60 s) outlived it (live attempts 172 and
// 173). The actor's heartbeats keep that renewal current; the session renews
// the request itself through SignedVMMaintenanceHostRequest once fenced.
func (b *DeploymentOwnership) SignedNewestVMMaintenanceHostRequest(ctx context.Context, a DeploymentApproval, key crypto.Signer, expectedPin string) ([]byte, error) {
	return b.signedVMMaintenanceHostRequest(ctx, a, key, expectedPin, true)
}

func (b *DeploymentOwnership) signedVMMaintenanceHostRequest(ctx context.Context, a DeploymentApproval, key crypto.Signer, expectedPin string, newest bool) ([]byte, error) {
	fail := func() ([]byte, error) {
		return nil, invalidBootstrapRecord("VM maintenance signing requires original controller enrollment")
	}
	if b == nil || b.clock == nil || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	pin, err := controllerkey.Pin(key)
	if err != nil || pin != expectedPin {
		return fail()
	}
	request, err := b.vmMaintenanceHostRequest(ctx, a, newest)
	if err != nil || ctx.Err() != nil {
		return fail()
	}
	started := b.clock().UTC()
	signature, err := controllerkey.Sign(key, expectedPin, hostoperation.MaintenanceSigningBytes(request))
	if err != nil || ctx.Err() != nil {
		return fail()
	}
	envelope := hostoperation.MaintenanceEnvelope{
		Schema: "HostVMMaintenanceEnvelopeV1", Request: request,
		Signature: signature,
	}
	raw, err := json.Marshal(envelope)
	now := b.clock().UTC()
	if err != nil || ctx.Err() != nil || now.Before(started) || !a.ValidAt(now) {
		return fail()
	}
	if _, err := hostoperation.ParseMaintenanceRequest(request, now); err != nil {
		return fail()
	}
	// Agent-backed signing may block. It cannot outlive the request, the
	// continuous ownership window, or the actor maintaining that ownership.
	b.mu.Lock()
	matched := !b.lost && b.scope == a.Scope() && b.windowFresh() && b.manager != nil && b.manager.done != nil
	if matched {
		select {
		case <-b.manager.done:
			matched = false
		default:
		}
	}
	b.mu.Unlock()
	if !matched {
		return fail()
	}
	finished := b.clock().UTC()
	if ctx.Err() != nil || finished.Before(now) || !a.ValidAt(finished) || !b.windowFresh() {
		return fail()
	}
	if _, err := hostoperation.ParseMaintenanceRequest(request, finished); err != nil {
		return fail()
	}
	return raw, nil
}

// DuringSignedVMMaintenanceHostStage keeps the reviewed owner under its
// continuous-work monitor while issuing exactly one signed request and running
// a caller-supplied host exchange. The callback must independently inspect the
// original VM, host and recovery resources; this wrapper never authorizes a
// maintenance effect by itself.
func DuringSignedVMMaintenanceHostStage(ctx context.Context, owner *DeploymentOwnership, approval DeploymentApproval, key crypto.Signer, expectedPin string, until time.Time, exchange func(context.Context, []byte) error) (OwnershipEvidence, error) {
	if exchange == nil {
		return OwnershipEvidence{}, invalidBootstrapRecord("VM maintenance host exchange unavailable")
	}
	return DuringVMMaintenanceStage(ctx, owner, approval, until, func(callCtx context.Context) error {
		signed, err := owner.SignedVMMaintenanceHostRequest(callCtx, approval, key, expectedPin)
		if err != nil {
			return err
		}
		return exchange(callCtx, signed)
	})
}
