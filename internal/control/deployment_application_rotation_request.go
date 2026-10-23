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

// ApplicationRotationHostRequest observes the active owner and serializes its exact
// reviewed acquisition for fresh native host checks. It does not dispatch work,
// authenticate a target, establish resource custody or acquire host exclusion.
// The host independently verifies the original enrollment and lock. This
// request preserves either V1 preparation-only or V2 lifecycle consent; each
// mutation must independently enforce the exact scope and lifecycle policy.
func (b *DeploymentOwnership) ApplicationRotationHostRequest(ctx context.Context, a DeploymentApproval) ([]byte, error) {
	fail := func() ([]byte, error) {
		return nil, invalidBootstrapRecord("application rotation host request requires current reviewed owner")
	}
	if b == nil || b.clock == nil || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	review, err := a.reviewedApplicationRotationForHost()
	if err != nil {
		return fail()
	}
	b.mu.Lock()
	matched := !b.lost && b.scope == a.Scope()
	b.mu.Unlock()
	if !matched || !a.ValidAt(b.clock().UTC()) {
		return fail()
	}
	e, err := b.Observe(ctx)
	now := b.clock().UTC()
	if err != nil || ctx.Err() != nil || !e.FreshAt(now) || !a.ValidAt(now) || !matchesDeploymentScope(e.handle.Record, a.Scope()) {
		return fail()
	}
	held, err := hostlock.ParseHeld(e.handle.Bytes, a.record.Project, a.record.Environment, now)
	if err != nil {
		return fail()
	}
	until := now.Add(hostoperation.ApplicationRotationRequestLifetime)
	for _, limit := range []time.Time{e.ValidUntil(), a.ValidUntil(), held.ValidUntil()} {
		if limit.Before(until) {
			until = limit
		}
	}
	request := hostoperation.ApplicationRotationRequest{Schema: "HostApplicationRotationRequestV1", Review: review, ApprovalSHA256: a.record.ApprovalSHA256, AcquisitionSHA256: held.AcquisitionSHA256(), Lock: append([]byte(nil), e.handle.Bytes...), LockGeneration: strconv.FormatUint(e.handle.Descriptor.Generation, 10), IssuedAt: now, ValidUntil: until}
	raw, err := json.Marshal(request)
	if err != nil {
		return fail()
	}
	if _, err := hostoperation.ParseApplicationRotationRequest(raw, b.clock().UTC()); err != nil || ctx.Err() != nil {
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

// SignedApplicationRotationHostRequest uses the original enrolled controller key to
// authenticate a fresh owner observation. The expected pin comes from the
// original enrollment, independently of the signer supplied here. A
// signed envelope still requires live host-side owner and resource checks.
func (b *DeploymentOwnership) SignedApplicationRotationHostRequest(ctx context.Context, a DeploymentApproval, key crypto.Signer, expectedPin string) ([]byte, error) {
	fail := func() ([]byte, error) {
		return nil, invalidBootstrapRecord("application rotation signing requires original controller enrollment")
	}
	if b == nil || b.clock == nil || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	pin, err := controllerkey.Pin(key)
	if err != nil || pin != expectedPin {
		return fail()
	}
	request, err := b.ApplicationRotationHostRequest(ctx, a)
	if err != nil || ctx.Err() != nil {
		return fail()
	}
	started := b.clock().UTC()
	signature, err := controllerkey.Sign(key, expectedPin, hostoperation.ApplicationRotationSigningBytes(request))
	if err != nil || ctx.Err() != nil {
		return fail()
	}
	envelope := hostoperation.ApplicationRotationEnvelope{
		Schema: "HostApplicationRotationEnvelopeV1", Request: request,
		Signature: signature,
	}
	raw, err := json.Marshal(envelope)
	now := b.clock().UTC()
	if err != nil || ctx.Err() != nil || now.Before(started) || !a.ValidAt(now) {
		return fail()
	}
	if _, err := hostoperation.ParseApplicationRotationRequest(request, now); err != nil {
		return fail()
	}
	// Agent-backed signing may block. It cannot outlive the request, the
	// continuous ownership window, or the actor maintaining that ownership.
	b.mu.Lock()
	matched := !b.lost && b.scope == a.Scope() && b.window.Load().freshAt(now) && b.manager != nil && b.manager.done != nil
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
	if ctx.Err() != nil || finished.Before(now) || !a.ValidAt(finished) || !b.window.Load().freshAt(finished) {
		return fail()
	}
	if _, err := hostoperation.ParseApplicationRotationRequest(request, finished); err != nil {
		return fail()
	}
	return raw, nil
}

// DuringSignedApplicationRotationHostStage keeps the reviewed owner under its
// continuous-work monitor while issuing exactly one signed request and running
// a caller-supplied host exchange. The callback must independently inspect the
// original VM, host and recovery resources; this wrapper never authorizes a
// credential change by itself.
func DuringSignedApplicationRotationHostStage(ctx context.Context, owner *DeploymentOwnership, approval DeploymentApproval, key crypto.Signer, expectedPin string, until time.Time, exchange func(context.Context, []byte) error) (OwnershipEvidence, error) {
	if exchange == nil {
		return OwnershipEvidence{}, invalidBootstrapRecord("application rotation host exchange unavailable")
	}
	review, err := approval.reviewedApplicationRotationForHost()
	if err != nil {
		return OwnershipEvidence{}, err
	}
	return duringApplicationRotationStage(ctx, owner, approval, until, review.Schema, func(callCtx context.Context) error {
		signed, err := owner.SignedApplicationRotationHostRequest(callCtx, approval, key, expectedPin)
		if err != nil {
			return err
		}
		return exchange(callCtx, signed)
	})
}

// The host exchange is shared, but the signed review retains its exact scope.
// Never choose a broader schema or retry with another approval kind on failure.
func (a DeploymentApproval) reviewedApplicationRotationForHost() (hostoperation.ApplicationRotationReview, error) {
	if a.rotation == nil || (a.rotation.Schema != "ApplicationRotationReviewV1" && a.rotation.Schema != "ApplicationRotationReviewV2") {
		return hostoperation.ApplicationRotationReview{}, invalidBootstrapRecord("application rotation host request requires reviewed consent")
	}
	return a.reviewedApplicationRotation(a.rotation.Schema)
}
