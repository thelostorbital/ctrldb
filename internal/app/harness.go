// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"time"

	"github.com/thelostorbital/ctrldb/internal/isolation"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

const (
	harnessEnvironmentClass = "disposable"
	rollbackStepPrefix      = "rollback-"
)

// HarnessFingerprints derives the closed HarnessStateV1 resource fingerprints
// from the approved plan's complete desired state. Every value is a SHA-256
// over canonical JSON of the exact resources or IAM contract it binds.
func HarnessFingerprints(plan bootstrap.CompiledPlan) (isolation.HarnessResourceFingerprints, error) {
	return bootstrap.HarnessFingerprints(plan)
}

// bootstrapStepIDs returns the sorted canonical step set the pending state
// admits. Rollback admits the same identifiers because recorded compensation
// is addressed by the step it compensates.
func bootstrapStepIDs(plan bootstrap.CompiledPlan) []string {
	intents := plan.Intents()
	ids := make([]string, len(intents))
	for index, intent := range intents {
		ids[index] = intent.StepID
	}
	sort.Strings(ids)
	return ids
}

// HarnessSeed builds the pending HarnessStateV1 seed from the approved plan,
// the durable envelope, and the approval window. Nothing is sourced from a
// previously stored state.
func HarnessSeed(plan bootstrap.CompiledPlan, operationID string, envelope EnvelopeRecord, approval ApprovalProof) (isolation.HarnessStateSeed, error) {
	fingerprints, err := HarnessFingerprints(plan)
	if err != nil {
		return isolation.HarnessStateSeed{}, err
	}
	reviewed := plan.Plan()
	steps := bootstrapStepIDs(plan)
	return isolation.HarnessStateSeed{
		ProjectID: reviewed.ProjectID, Environment: reviewed.Environment, EnvironmentClass: harnessEnvironmentClass,
		ManifestHash: plan.Binding().ManifestHash,
		ApprovedPlan: isolation.PlanIdentity{ID: reviewed.PlanID, Hash: reviewed.PlanHash},
		OperationID:  operationID, BootstrapEnvelopeHash: envelope.Hash, ControlRecordGeneration: envelope.Generation,
		Resources: fingerprints, CleanupCapabilities: plan.CleanupCapabilities(),
		BootstrapSteps: steps, RollbackSteps: append([]string(nil), steps...),
		ApprovedAt: approval.ApprovedAt, ApprovalValidUntil: approval.ValidUntil,
	}, nil
}

// harnessExpectation is the trusted admission binding for the pending phase.
func harnessExpectation(seed isolation.HarnessStateSeed) isolation.HarnessStateExpectation {
	return isolation.HarnessStateExpectation{
		ProjectID: seed.ProjectID, Environment: seed.Environment, EnvironmentClass: seed.EnvironmentClass,
		ManifestHash: seed.ManifestHash, ApprovedPlan: seed.ApprovedPlan, OperationID: seed.OperationID,
		BootstrapEnvelopeHash: seed.BootstrapEnvelopeHash, ControlRecordGeneration: seed.ControlRecordGeneration,
		Resources: seed.Resources, CleanupCapabilities: append([]isolation.CleanupCapability(nil), seed.CleanupCapabilities...),
		BootstrapSteps: append([]string(nil), seed.BootstrapSteps...), RollbackSteps: append([]string(nil), seed.RollbackSteps...),
		ApprovedAt: seed.ApprovedAt, ApprovalValidUntil: seed.ApprovalValidUntil,
		BootstrapPhase: isolation.BootstrapPhasePending, TestUsability: isolation.TestUsabilityUnusable,
	}
}

func hashJSON(value any) (string, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", denied("canonical encoding failed")
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

func utcNow(clock func() time.Time) time.Time {
	return clock().UTC().Truncate(time.Second)
}
