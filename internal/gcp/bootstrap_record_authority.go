// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

type bootstrapRecordAuthority struct {
	envelope control.BootstrapEnvelopeV2
	plan     bootstrap.CompiledPlan
	storage  *StorageClient
	target   StorageTarget
	prover   control.BootstrapPermissionProver
	gate     chan struct{}
	proofs   map[string]bootstrap.PermissionEvidence
}

func newBootstrapRecordAuthority(options BootstrapAuditStoreOptions) (*bootstrapRecordAuthority, error) {
	if options.Storage == nil || options.Storage.clock == nil {
		return nil, bootstrapStoragePortError("record storage")
	}
	encoded, err := json.Marshal(options.Envelope)
	if err != nil {
		return nil, bootstrapStoragePortError("record envelope")
	}
	envelope, err := control.ParseBootstrapEnvelopeV2(encoded)
	if err != nil {
		return nil, bootstrapStoragePortError("record envelope")
	}
	plan, err := bootstrap.ParseCompiledPlan(envelope.Plan)
	if err != nil || !plan.RequiresStepPermissionEvidence() {
		return nil, bootstrapStoragePortError("record staged plan")
	}
	prover, err := NewBootstrapPermissionPort(options.Read, options.IAM, options.Configuration, plan)
	if err != nil {
		return nil, err
	}
	return &bootstrapRecordAuthority{envelope: envelope, plan: plan, storage: options.Storage,
		target: StorageTarget{Account: envelope.ApprovingHuman, Configuration: options.Configuration}, prover: prover,
		gate: make(chan struct{}, 1), proofs: make(map[string]bootstrap.PermissionEvidence)}, nil
}

// Records are the durable basis for phase claims and therefore cannot require
// their own already-written claim. Their separate authority is the sealed
// approval plus fresh exact record permissions. The resulting session
// admits only record operations, never infrastructure mutations.
func (port *bootstrapRecordAuthority) sessionFor(ctx context.Context, step string) (*StorageSession, error) {
	if port == nil || ctx == nil || ctx.Err() != nil {
		return nil, bootstrapStoragePortError("record context")
	}
	switch step {
	case "bootstrap-owner-election", "k2l-bootstrap-lock", "k2h-lock-adoption", "k4-seed-control", "k5-lock-continuity":
	default:
		return nil, bootstrapStoragePortError("non-record authorization step")
	}
	// Serialize proof refreshes without making a canceled record operation
	// wait for another operation's provider timeout.
	select {
	case port.gate <- struct{}{}:
		defer func() { <-port.gate }()
	case <-ctx.Done():
		return nil, bootstrapStoragePortError("record context")
	}
	if ctx.Err() != nil {
		return nil, bootstrapStoragePortError("record context")
	}
	now := port.storage.clock().UTC()
	if now.Before(port.envelope.Approval.ApprovedAt) || !now.Before(port.envelope.Approval.ValidUntil) || !now.Before(port.plan.Plan().ExpiresAt) {
		return nil, bootstrapStoragePortError("record approval expired")
	}
	proof := port.proofs[step]
	if bootstrap.ValidateStepPermissionEvidence(port.plan, step, proof, now) != nil {
		proof, err := port.prover.ProveStepPermissions(ctx, port.plan, step)
		if err != nil {
			return nil, err
		}
		now = port.storage.clock().UTC()
		if err := bootstrap.ValidateStepPermissionEvidence(port.plan, step, proof, now); err != nil {
			return nil, err
		}
		port.proofs[step] = proof
	}
	var intent bootstrap.StepIntent
	for _, candidate := range port.plan.Intents() {
		if candidate.StepID == step {
			intent = candidate
			break
		}
	}
	var resources []bootstrap.DesiredResource
	for _, id := range intent.ResourceIDs {
		for _, resource := range port.plan.DesiredResources() {
			if resource.ID == id {
				resources = append(resources, resource)
				break
			}
		}
	}

	authorization := StorageMutationAuthorization{
		PlanDocumentSHA256: port.envelope.PlanDocumentSHA256, PlanV1Hash: port.envelope.PlanV1Hash,
		EnvelopeBindingSHA256: port.envelope.EnvelopeBindingSHA256, OperationID: port.envelope.OperationID,
		StepID: step, Attempt: 1, ExecutingIdentity: domain.IdentityHuman, ObservationRevision: port.proofs[step].Revision,
		ObservedAt: port.proofs[step].ObservedAt, ValidUntil: earliestVerifiedClaimDeadline(port.proofs[step].ValidUntil, port.envelope.Approval.ValidUntil, port.plan.Plan().ExpiresAt),
		AuthorizationValidUntil: port.envelope.Approval.ValidUntil, Now: now,
	}
	if err := validateStorageAuthorizationBase(authorization, intent, false); err != nil {
		return nil, err
	}
	session, err := port.storage.newStorageSession(authorization, intent, resources, port.target)
	if err != nil {
		return nil, err
	}
	if err := session.fresh(); err != nil {
		return nil, err
	}
	return session, nil
}
