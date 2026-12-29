// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/controllerkey"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
)

var errVMMaintenanceOwnedInspection = errors.New("approved original maintenance owner/host inspection incomplete; preserve records")

type OriginalVMMaintenanceOwnedInspectionOptions struct {
	Admission OriginalVMMaintenanceAdmissionOptions
	Owner     *control.DeploymentOwnership
	// ControllerKey must match the original enrollment. Only its public key
	// and signing operation are required; private bytes are not exported.
	ControllerKey crypto.Signer
}

// InspectOwnedOriginalVMMaintenanceHost is read-only. It repeats pricing,
// recovery, protected-compute and scheduled-ledger admission while the original
// approved owner is monitored; only then does it sign one current host request
// and inspect the original VM through independently refreshed pinned SSH.
// The receipt cannot authorize PITR pause, service stop or a VM mutation.
func (c *ReadClient) InspectOwnedOriginalVMMaintenanceHost(ctx context.Context, o OriginalVMMaintenanceOwnedInspectionOptions) ([]byte, error) {
	fail := func() ([]byte, error) { return nil, errVMMaintenanceOwnedInspection }
	if c == nil || c.clock == nil || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	started := c.clock().UTC()
	h, err := readOriginalVMMaintenanceHistory(o.Admission.Directory, o.Admission.Approval.PlanJSON(), started)
	if err != nil {
		return fail()
	}
	if o.Admission.HostAccess == nil {
		return fail()
	}
	supply := o.Admission.HostAccess
	credential := &maintenanceHostCredential{issue: func(ctx context.Context) (hosttransport.Request, *maintenanceCredentialEvidence, error) {
		access, err := supply(ctx)
		return access, nil, err
	}}
	o.Admission.HostAccess = credential.hostAccess
	return observeOwnedOriginalVMMaintenanceHost(ctx, h, o.Admission.Approval, o.Owner, o.ControllerKey, credential, c.clock, maintenanceOwnedReads{
		admission: func(ctx context.Context) ([]byte, error) {
			return c.InspectOriginalVMMaintenanceAdmission(ctx, o.Admission)
		},
		host: func(ctx context.Context, public ed25519.PublicKey, signed []byte) (hosttransport.MaintenanceAdmissionInspection, error) {
			access, _, issued := credential.current()
			if !issued {
				return hosttransport.MaintenanceAdmissionInspection{}, errVMMaintenanceOwnedInspection
			}
			return c.readOriginalVMMaintenanceSignedHost(ctx, h, access, public, signed)
		},
	})
}

type maintenanceOwnedReads struct {
	admission func(context.Context) ([]byte, error)
	host      func(context.Context, ed25519.PublicKey, []byte) (hosttransport.MaintenanceAdmissionInspection, error)
}

// The admission takes the host credential (credential.hostAccess); the signed
// host read and the closing checks then use that same credential.
func observeOwnedOriginalVMMaintenanceHost(ctx context.Context, h *originalVMMaintenanceHistory, approval control.DeploymentApproval, owner *control.DeploymentOwnership, key crypto.Signer, credential *maintenanceHostCredential, clock func() time.Time, reads maintenanceOwnedReads) ([]byte, error) {
	fail := func() ([]byte, error) { return nil, errVMMaintenanceOwnedInspection }
	if ctx == nil || ctx.Err() != nil || h == nil || clock == nil || owner == nil || credential == nil || reads.admission == nil || reads.host == nil {
		return fail()
	}
	started := clock().UTC()
	if !h.current(started) || !approval.ValidAt(started) {
		return fail()
	}
	public, err := controllerkey.PublicKey(key)
	if err != nil || backupHash(public) != h.basis.boot.grant.SessionKeySHA256() {
		return fail()
	}
	until := started.Add(5 * time.Minute)
	for _, bound := range []time.Time{approval.ValidUntil(), h.basis.recovery.validUntil} {
		if bound.Before(until) {
			until = bound
		}
	}
	if !started.Before(until) {
		return fail()
	}
	var provider []byte
	var providerUntil time.Time
	var inspected hosttransport.MaintenanceAdmissionInspection
	var requestSHA string
	evidence, err := control.DuringVMMaintenanceStage(ctx, owner, approval, until, func(callCtx context.Context) error {
		var err error
		provider, err = reads.admission(callCtx)
		if err != nil {
			return err
		}
		var admission struct {
			Schema, ApprovalSHA256, ReviewSHA256, ServiceEvidenceSHA256 string
			ValidUntil                                                  time.Time
		}
		if json.Unmarshal(provider, &admission) != nil || admission.Schema != "OriginalVMMaintenanceAdmissionV1" || admission.ApprovalSHA256 != approval.Scope().EnvelopeSHA256 || admission.ReviewSHA256 != h.digest || admission.ServiceEvidenceSHA256 != h.review.ServiceEvidenceSHA256 || !clock().UTC().Before(admission.ValidUntil) {
			return errVMMaintenanceOwnedInspection
		}
		providerUntil = admission.ValidUntil
		access, _, issued := credential.current()
		if !issued || !originalMaintenanceHostAccessMatches(h.basis, access, clock().UTC()) {
			return errVMMaintenanceOwnedInspection
		}
		signed, err := owner.SignedVMMaintenanceHostRequest(callCtx, approval, key, h.basis.boot.grant.SessionKeySHA256())
		if err != nil || !clock().UTC().Before(providerUntil) {
			return errVMMaintenanceOwnedInspection
		}
		var envelope hostoperation.MaintenanceEnvelope
		if json.Unmarshal(signed, &envelope) != nil {
			return errVMMaintenanceOwnedInspection
		}
		requestSHA = backupHash(envelope.Request)
		inspected, err = reads.host(callCtx, public, signed)
		if err != nil || !clock().UTC().Before(providerUntil) || !inspected.Matches(h.basis.boot.grant, requestSHA, clock().UTC()) {
			return errVMMaintenanceOwnedInspection
		}
		return nil
	})
	now := clock().UTC()
	access, _, issued := credential.current()
	if err != nil || ctx.Err() != nil || !issued || !h.current(now) || !approval.ValidAt(now) || !originalMaintenanceHostAccessMatches(h.basis, access, now) ||
		!now.Before(providerUntil) || !inspected.Matches(h.basis.boot.grant, requestSHA, now) || !evidence.FreshAt(now) {
		return fail()
	}
	for _, bound := range []time.Time{providerUntil, inspected.ValidUntil(), evidence.ValidUntil(), access.ExpiresAt} {
		if bound.Before(until) {
			until = bound
		}
	}
	if !now.Before(until) {
		return fail()
	}
	receipt, err := json.Marshal(struct {
		Schema, ApprovalSHA256, ReviewSHA256, ProviderAdmissionSHA256, HostRequestSHA256, HostAdmissionSHA256, OwnerEvidenceSHA256 string
		ObservedAt, CompletedAt, ValidUntil                                                                                        time.Time
	}{"OriginalVMMaintenanceOwnedInspectionV1", approval.Scope().EnvelopeSHA256, h.digest, backupHash(provider), requestSHA, backupHash(inspected.JSON()), evidence.SHA256(), started, now, until})
	if err != nil || len(receipt) > 8192 || ctx.Err() != nil || !now.Before(until) {
		return fail()
	}
	return receipt, nil
}
