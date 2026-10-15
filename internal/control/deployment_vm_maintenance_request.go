// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostlock"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// VMMaintenanceHostRequest observes the active owner and serializes its exact
// reviewed acquisition for fresh native host checks. It does not dispatch work,
// authenticate a target, establish resource custody or acquire host exclusion.
// Callers must retain this owner through all stages, including both halves of a
// restart. The host independently verifies the original enrollment and lock.
func (b *DeploymentOwnership) VMMaintenanceHostRequest(ctx context.Context, a DeploymentApproval) ([]byte, error) {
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
	e, err := b.Observe(ctx)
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
// original enrollment, independently of the private key supplied here. A
// signed envelope still requires live host-side owner and resource checks.
func (b *DeploymentOwnership) SignedVMMaintenanceHostRequest(ctx context.Context, a DeploymentApproval, key ed25519.PrivateKey, expectedPin string) ([]byte, error) {
	fail := func() ([]byte, error) {
		return nil, invalidBootstrapRecord("VM maintenance signing requires original controller enrollment")
	}
	if len(key) != ed25519.PrivateKeySize || !bytes.Equal(key, ed25519.NewKeyFromSeed(key.Seed())) {
		return fail()
	}
	public := key.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(public)
	if hex.EncodeToString(sum[:]) != expectedPin {
		return fail()
	}
	request, err := b.VMMaintenanceHostRequest(ctx, a)
	if err != nil || ctx.Err() != nil {
		return fail()
	}
	envelope := hostoperation.MaintenanceEnvelope{
		Schema: "HostVMMaintenanceEnvelopeV1", Request: request,
		Signature: ed25519.Sign(key, hostoperation.MaintenanceSigningBytes(request)),
	}
	raw, err := json.Marshal(envelope)
	if err != nil || ctx.Err() != nil {
		return fail()
	}
	return raw, nil
}

// DuringSignedVMMaintenanceHostStage keeps the reviewed owner under its
// continuous-work monitor while issuing exactly one signed request and running
// a caller-supplied host exchange. The callback must independently inspect the
// original VM, host and recovery resources; this wrapper never authorizes a
// maintenance effect by itself.
func DuringSignedVMMaintenanceHostStage(ctx context.Context, owner *DeploymentOwnership, approval DeploymentApproval, key ed25519.PrivateKey, expectedPin string, until time.Time, exchange func(context.Context, []byte) error) (OwnershipEvidence, error) {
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
