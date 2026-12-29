// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

func TestAuditProtocolStoreRejectsUnresolvedOwnerAuthority(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clock := &coordinatorClock{now: fixtureNow.Add(3 * time.Minute)}
	envelope := fixtureEnvelopeV2(t)
	audit := NewMemoryAuditStoreWithClock(clock.Now)
	control := NewMemoryControlStoreWithClock(clock.Now)
	protocol, err := NewAuditProtocolStore(audit, envelope, control)
	if err != nil {
		t.Fatal(err)
	}
	approvalName, err := BootstrapApprovalObjectName(envelope.Environment, envelope.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	approvalBytes, err := json.Marshal(envelope.Approval)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := audit.Create(ctx, approvalName, approvalBytes); err != nil {
		t.Fatal(err)
	}
	plan, err := bootstrap.ParseCompiledPlan(envelope.Plan)
	if err != nil {
		t.Fatal(err)
	}
	var intent bootstrap.StepIntent
	for _, candidate := range plan.Intents() {
		if candidate.StepID == "k2-control-bucket" {
			intent = candidate
			break
		}
	}
	if intent.StepID == "" {
		t.Fatal("fixture plan has no K2 intent")
	}
	resources := make([]ExpectedObservationV2, len(intent.ResourceIDs))
	for index, resourceID := range intent.ResourceIDs {
		for _, observation := range envelope.ExpectedObservations {
			if observation.ResourceID == resourceID {
				resources[index] = observation
			}
		}
	}
	claimedAt := fixtureNow.Add(4 * time.Minute)
	providerTime := claimedAt.Add(-time.Minute)
	descriptor := fixtureDescriptorV2(99, providerTime)
	ownerName, _ := BootstrapOwnerObjectName(envelope.Environment, envelope.OperationID, 1)
	heartbeatName, _ := BootstrapHeartbeatObjectName(envelope.Environment, envelope.OperationID, 1, 1)
	_, err = protocol.CreateAndVerifyClaim(ctx, StoragePhaseAuthorization{
		Phase: intent.Kind, StepID: intent.StepID, Attempt: 1,
		Authority: ClaimAuthorityV1{
			Kind: AuthorityBootstrapOwner, OwnerRef: ownerName.String(), Owner: &descriptor,
			OwnerSHA256: repeatHex("a"), OwnerHeartbeatRef: heartbeatName.String(),
			OwnerHeartbeat: &descriptor, OwnerHeartbeatSHA256: repeatHex("b"),
			OwnerEpoch: 1, HolderSessionID: fixtureHolderV2().SessionID,
		},
		ApprovalRef: approvalName.String(), Approval: envelope.Approval,
		ExecutingIdentity: intent.ExecutingIdentity, ObservationRevision: repeatHex("c"),
		ObservedAt: claimedAt.Add(-time.Second), ObservationValidUntil: claimedAt.Add(time.Minute),
		Resources: resources, ClaimedAt: claimedAt,
	})
	if !errors.Is(err, ErrInvalidBootstrapRecord) {
		t.Fatalf("forged unresolved owner authority error = %v", err)
	}
}
