// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

func fixtureApprovalV2(t *testing.T) BootstrapApprovalProofV2 {
	t.Helper()
	value, err := NewBootstrapApprovalProofV2(
		fixturePlan(t),
		fixtureOperationID,
		fixtureAccount,
		fixtureNow.Add(time.Minute),
		fixtureNow.Add(30*time.Minute),
	)
	if err != nil {
		t.Fatalf("NewBootstrapApprovalProofV2() unexpected error: %v", err)
	}
	return value
}

func fixtureEnvelopeV2(t *testing.T) BootstrapEnvelopeV2 {
	t.Helper()
	plan := fixturePlan(t)
	approval, err := NewBootstrapApprovalProofV2(
		plan,
		fixtureOperationID,
		fixtureAccount,
		fixtureNow.Add(time.Minute),
		fixtureNow.Add(30*time.Minute),
	)
	if err != nil {
		t.Fatalf("NewBootstrapApprovalProofV2() unexpected error: %v", err)
	}
	value, err := NewBootstrapEnvelopeV2(
		plan,
		fixtureOperationID,
		approval,
		fixtureJournalEntry(plan, fixtureNow.Add(2*time.Minute)),
		fixtureNow.Add(2*time.Minute),
	)
	if err != nil {
		t.Fatalf("NewBootstrapEnvelopeV2() unexpected error: %v", err)
	}
	return value
}

func fixtureHolderV2() BootstrapHolderV1 {
	return BootstrapHolderV1{
		Account:       fixtureAccount,
		WorkstationID: "ws-" + strings.Repeat("3", 32),
		Hostname:      "worker.example.invalid",
		PID:           4242,
		SessionID:     strings.Repeat("1", 32),
	}
}

func fixtureDescriptorV2(generation uint64, at time.Time) ProviderObjectDescriptorV1 {
	return ProviderObjectDescriptorV1{
		Generation:  generation,
		Size:        17,
		CRC32C:      123,
		TimeCreated: at,
	}
}

func fixtureHeldLockV2(t *testing.T) LockRecordV2 {
	t.Helper()
	envelope := fixtureEnvelopeV2(t)
	at := fixtureNow.Add(4 * time.Minute)
	value := LockRecordV2{
		Schema:                  LockRecordSchemaV2,
		Project:                 envelope.Project,
		Environment:             envelope.Environment,
		State:                   LockStateHeld,
		WorkflowID:              envelope.WorkflowID,
		OperationID:             envelope.OperationID,
		PlanID:                  envelope.PlanID,
		PlanV1Hash:              envelope.PlanV1Hash,
		PlanDocumentSHA256:      envelope.PlanDocumentSHA256,
		ContractHash:            envelope.ContractHash,
		EnvelopeSHA256:          envelope.EnvelopeSHA256,
		EnvelopeBindingSHA256:   envelope.EnvelopeBindingSHA256,
		AcquisitionID:           strings.Repeat("2", 32),
		Holder:                  pointer(fixtureHolderV2()),
		AcquiredAt:              pointer(at),
		HeartbeatAt:             pointer(at),
		LeaseUntil:              pointer(at.Add(300 * time.Second)),
		AuthorizationValidUntil: pointer(fixtureNow.Add(30 * time.Minute)),
		ExcludesHostAutomations: true,
		Readers:                 []string{},
		Client:                  &LockClientV1{Schema: LockClientSchemaV1, HeartbeatSequence: 1},
		CLIVersion:              "v0.0.0-test",
	}
	sealed, _, err := SealLockRecordV2(value)
	if err != nil {
		t.Fatalf("SealLockRecordV2() unexpected error: %v", err)
	}
	return sealed
}

func pointer[T any](value T) *T { return &value }

func TestBootstrapApprovalAndEnvelopeV2RoundTrip(t *testing.T) {
	t.Parallel()

	approval := fixtureApprovalV2(t)
	sealedApproval, approvalJSON, err := SealBootstrapApprovalProofV2(approval)
	if err != nil {
		t.Fatalf("SealBootstrapApprovalProofV2() unexpected error: %v", err)
	}
	parsedApproval, err := ParseBootstrapApprovalProofV2(approvalJSON)
	if err != nil || parsedApproval != sealedApproval {
		t.Fatalf("approval round trip = %#v, %v", parsedApproval, err)
	}

	envelope := fixtureEnvelopeV2(t)
	sealedEnvelope, envelopeJSON, err := SealBootstrapEnvelopeV2(envelope)
	if err != nil {
		t.Fatalf("SealBootstrapEnvelopeV2() unexpected error: %v", err)
	}
	parsedEnvelope, err := ParseBootstrapEnvelopeV2(envelopeJSON)
	if err != nil {
		t.Fatalf("ParseBootstrapEnvelopeV2() unexpected error: %v", err)
	}
	reencoded, err := json.Marshal(parsedEnvelope)
	if err != nil || !bytes.Equal(reencoded, envelopeJSON) ||
		parsedEnvelope.EnvelopeSHA256 != sealedEnvelope.EnvelopeSHA256 {
		t.Fatal("envelope canonical round trip changed bytes or lineage hash")
	}
	if len(parsedEnvelope.ExpectedObservations) != len(fixturePlan(t).DesiredResources()) {
		t.Fatal("envelope omitted a sealed desired-resource observation")
	}
}

func TestLockRecordV2HeldRenewedAndReleasedAreCanonical(t *testing.T) {
	t.Parallel()

	held := fixtureHeldLockV2(t)
	_, heldJSON, err := SealLockRecordV2(held)
	if err != nil {
		t.Fatalf("SealLockRecordV2(held) unexpected error: %v", err)
	}
	if _, err := ParseLockRecordV2(heldJSON); err != nil {
		t.Fatalf("ParseLockRecordV2(held) unexpected error: %v", err)
	}

	renewed := held
	next := held.HeartbeatAt.Add(30 * time.Second)
	renewed.HeartbeatAt = &next
	lease := next.Add(300 * time.Second)
	renewed.LeaseUntil = &lease
	renewed.Client = &LockClientV1{
		Schema:            LockClientSchemaV1,
		HeartbeatSequence: held.Client.HeartbeatSequence + 1,
	}
	renewed.RecordSHA256 = ""
	renewed, _, err = SealLockRecordV2(renewed)
	if err != nil {
		t.Fatalf("SealLockRecordV2(renewed) unexpected error: %v", err)
	}
	if err := ValidateRenewedLockV2(held, renewed); err != nil {
		t.Fatalf("ValidateRenewedLockV2() unexpected error: %v", err)
	}

	released := LockRecordV2{
		Schema:      LockRecordSchemaV2,
		Project:     held.Project,
		Environment: held.Environment,
		State:       LockStateReleased,
		Readers:     []string{},
		CLIVersion:  held.CLIVersion,
	}
	_, releasedJSON, err := SealLockRecordV2(released)
	if err != nil {
		t.Fatalf("SealLockRecordV2(released) unexpected error: %v", err)
	}
	if bytes.Contains(releasedJSON, []byte("acquisitionId")) ||
		bytes.Contains(releasedJSON, []byte("holder")) ||
		bytes.Contains(releasedJSON, []byte("client")) {
		t.Fatalf("released encoding retained held-only fields: %s", releasedJSON)
	}
	if _, err := ParseLockRecordV2(releasedJSON); err != nil {
		t.Fatalf("ParseLockRecordV2(released) unexpected error: %v", err)
	}
}

func TestProtocolParsersRejectAmbiguousAndNoncanonicalJSON(t *testing.T) {
	t.Parallel()

	held := fixtureHeldLockV2(t)
	_, encoded, err := SealLockRecordV2(held)
	if err != nil {
		t.Fatal(err)
	}
	tests := map[string][]byte{
		"duplicate": bytes.Replace(
			encoded,
			[]byte(`"schema":`),
			[]byte(`"schema":"ctrldb.ctrlboard.dev/lock/v2","schema":`),
			1,
		),
		"unknown": bytes.Replace(
			encoded,
			[]byte(`{"schema":`),
			[]byte(`{"unknown":1,"schema":`),
			1,
		),
		"null":       bytes.Replace(encoded, []byte(`"readers":[]`), []byte(`"readers":null`), 1),
		"trailing":   append(append([]byte(nil), encoded...), []byte("{}")...),
		"whitespace": append(append([]byte(nil), encoded...), '\n'),
		"oversized":  bytes.Repeat([]byte("x"), MaxLockRecordV2Bytes+1),
	}
	for name, document := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseLockRecordV2(document); !errors.Is(err, ErrInvalidBootstrapRecord) {
				t.Fatalf("ParseLockRecordV2() error = %v; want ErrInvalidBootstrapRecord", err)
			}
		})
	}
}

type protocolDocumentFixture struct {
	encoded []byte
	limit   int
	parse   func([]byte) error
}

func TestEveryBootstrapProtocolRecordRoundTripsAndRejectsHostileJSON(t *testing.T) {
	t.Parallel()
	for name, fixture := range fixtureProtocolDocuments(t) {
		fixture := fixture
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if len(fixture.encoded) > fixture.limit {
				t.Fatalf("valid record size %d exceeds limit %d", len(fixture.encoded), fixture.limit)
			}
			if err := fixture.parse(fixture.encoded); err != nil {
				t.Fatalf("canonical parse: %v", err)
			}
			hostile := map[string][]byte{
				"duplicate":  bytes.Replace(fixture.encoded, []byte(`"schema":`), []byte(`"schema":"duplicate","schema":`), 1),
				"unknown":    bytes.Replace(fixture.encoded, []byte(`{"schema":`), []byte(`{"unknown":true,"schema":`), 1),
				"null":       []byte("null"),
				"trailing":   append(append([]byte(nil), fixture.encoded...), []byte("{}")...),
				"whitespace": append(append([]byte(nil), fixture.encoded...), '\n'),
				"tamper":     bytes.Replace(fixture.encoded, []byte(`"project":"example-project"`), []byte(`"project":"tampered-project"`), 1),
				"at-limit":   bytes.Repeat([]byte("x"), fixture.limit),
				"over-limit": bytes.Repeat([]byte("x"), fixture.limit+1),
			}
			for hostileName, document := range hostile {
				if err := fixture.parse(document); !errors.Is(err, ErrInvalidBootstrapRecord) {
					t.Errorf("%s error = %v; want ErrInvalidBootstrapRecord", hostileName, err)
				}
			}
		})
	}
}

func fixtureProtocolDocuments(t *testing.T) map[string]protocolDocumentFixture {
	t.Helper()
	envelope := fixtureEnvelopeV2(t)
	approval, approvalJSON, err := SealBootstrapApprovalProofV2(envelope.Approval)
	if err != nil {
		t.Fatal(err)
	}
	_, envelopeJSON, err := SealBootstrapEnvelopeV2(envelope)
	if err != nil {
		t.Fatal(err)
	}
	approvalName, err := BootstrapApprovalObjectName(envelope.Environment, envelope.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	approvalRef := RecordRefV1{
		Name:       approvalName.String(),
		Descriptor: fixtureDescriptorV2(1, fixtureNow.Add(2*time.Minute)), RecordSHA256: approval.RecordSHA256,
	}
	owner, ownerJSON, err := SealBootstrapOwnerV1(BootstrapOwnerV1{
		Schema: BootstrapOwnerSchemaV1, Project: envelope.Project, Environment: envelope.Environment,
		WorkflowID: envelope.WorkflowID, OperationID: envelope.OperationID, PlanID: envelope.PlanID,
		PlanV1Hash: envelope.PlanV1Hash, PlanDocumentSHA256: envelope.PlanDocumentSHA256,
		ContractHash: envelope.ContractHash, EnvelopeSHA256: envelope.EnvelopeSHA256,
		EnvelopeBindingSHA256: envelope.EnvelopeBindingSHA256, Epoch: 1, Holder: fixtureHolderV2(),
		AuthorizationRef: approvalRef, StartPhase: string(domain.BootstrapLifecyclePrelockOwner),
	})
	if err != nil {
		t.Fatal(err)
	}
	ownerName, err := BootstrapOwnerObjectName(envelope.Environment, envelope.OperationID, 1)
	if err != nil {
		t.Fatal(err)
	}
	ownerRef := RecordRefV1{
		Name:       ownerName.String(),
		Descriptor: fixtureDescriptorV2(2, fixtureNow.Add(3*time.Minute)), RecordSHA256: owner.RecordSHA256,
	}
	_, heartbeatJSON, err := SealBootstrapHeartbeatV1(BootstrapHeartbeatV1{
		Schema: BootstrapHeartbeatSchemaV1, Project: envelope.Project, Environment: envelope.Environment,
		WorkflowID: envelope.WorkflowID, OperationID: envelope.OperationID, PlanID: envelope.PlanID,
		EnvelopeSHA256: envelope.EnvelopeSHA256, EnvelopeBindingSHA256: envelope.EnvelopeBindingSHA256,
		OwnerRef: ownerRef, Epoch: 1, HolderSessionID: owner.Holder.SessionID, Sequence: 1,
		EmittedAt: fixtureNow.Add(3 * time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	claim, claimJSON, err := SealBootstrapPhaseClaimV1(BootstrapPhaseClaimV1{
		Schema: BootstrapPhaseClaimSchemaV1, Project: envelope.Project, Environment: envelope.Environment,
		WorkflowID: envelope.WorkflowID, OperationID: envelope.OperationID, PlanID: envelope.PlanID,
		PlanV1Hash: envelope.PlanV1Hash, PlanDocumentSHA256: envelope.PlanDocumentSHA256,
		ContractHash: envelope.ContractHash, EnvelopeSHA256: envelope.EnvelopeSHA256,
		EnvelopeBindingSHA256: envelope.EnvelopeBindingSHA256, Phase: bootstrap.IntentAuditBootstrap,
		StepID: "k1a-audit-handoff", Attempt: 1, Authority: ClaimAuthorityV1{Kind: AuthorityApproval},
		ApprovalRef: approvalRef.Name, Approval: approval, ExecutingIdentity: domain.IdentityHuman,
		ObservationRevision: strings.Repeat("a", 64), ObservedAt: fixtureNow.Add(2 * time.Minute),
		ObservationValidUntil: fixtureNow.Add(20 * time.Minute), Resources: []ExpectedObservationV2{envelope.ExpectedObservations[0]},
		ClaimedAt: fixtureNow.Add(3 * time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	claimDescriptor := DescribeContent(claimJSON)
	claimDescriptor.Generation = 3
	claimDescriptor.TimeCreated = fixtureNow.Add(3 * time.Minute)
	claimName, err := BootstrapClaimObjectName(envelope.Environment, envelope.OperationID, claim.StepID, claim.Attempt)
	if err != nil {
		t.Fatal(err)
	}
	claimRef := RecordRefV1{
		Name:       claimName.String(),
		Descriptor: ProviderDescriptor(claimDescriptor), RecordSHA256: claim.RecordSHA256,
	}
	_, resultJSON, err := SealBootstrapPhaseResultV1(BootstrapPhaseResultV1{
		Schema: BootstrapPhaseResultSchemaV1, Project: envelope.Project, Environment: envelope.Environment,
		WorkflowID: envelope.WorkflowID, OperationID: envelope.OperationID, PlanID: envelope.PlanID,
		PlanV1Hash: envelope.PlanV1Hash, PlanDocumentSHA256: envelope.PlanDocumentSHA256,
		ContractHash: envelope.ContractHash, EnvelopeSHA256: envelope.EnvelopeSHA256,
		EnvelopeBindingSHA256: envelope.EnvelopeBindingSHA256, Phase: claim.Phase, StepID: claim.StepID,
		Attempt: claim.Attempt, ClaimRef: claimRef.Name, Claim: claimRef.Descriptor, ClaimSHA256: claim.RecordSHA256,
		Outcome: ResultCreated, CallIssued: true, Resources: []BootstrapResultResourceV1{{
			ResourceID: claim.Resources[0].ResourceID, ProviderID: claim.Resources[0].ProviderID,
			Outcome: ResultCreated, ObservedStateFingerprint: claim.Resources[0].DesiredStateFingerprint,
			ProviderDescriptorSHA256: strings.Repeat("b", 64),
		}}, ErrorClass: ResultErrorNone, NextLifecycleState: ResultContinue, RecordedAt: fixtureNow.Add(4 * time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	held := fixtureHeldLockV2(t)
	_, lockJSON, err := SealLockRecordV2(held)
	if err != nil {
		t.Fatal(err)
	}
	pendingRef := RecordRefV1{Name: HarnessStateObjectName().String(), Descriptor: fixtureDescriptorV2(5, fixtureNow.Add(5*time.Minute)), RecordSHA256: strings.Repeat("c", 64)}
	lockName, err := LockObjectName(envelope.Environment)
	if err != nil {
		t.Fatal(err)
	}
	_, adoptionJSON, err := SealBootstrapLockAdoptedV1(BootstrapLockAdoptedV1{
		Schema: BootstrapLockAdoptedSchemaV1, Project: envelope.Project, Environment: envelope.Environment,
		WorkflowID: envelope.WorkflowID, OperationID: envelope.OperationID, PlanID: envelope.PlanID,
		PlanV1Hash: envelope.PlanV1Hash, PlanDocumentSHA256: envelope.PlanDocumentSHA256,
		ContractHash: envelope.ContractHash, EnvelopeSHA256: envelope.EnvelopeSHA256,
		EnvelopeBindingSHA256: envelope.EnvelopeBindingSHA256, OwnerRef: ownerRef.Name,
		OwnerSHA256: owner.RecordSHA256, OwnerEpoch: 1, HolderSessionID: owner.Holder.SessionID,
		LockRef: lockName.String(), Lock: fixtureDescriptorV2(4, fixtureNow.Add(4*time.Minute)),
		LockSHA256: held.RecordSHA256, AcquisitionID: held.AcquisitionID,
		FirstLockHeartbeat: fixtureDescriptorV2(6, fixtureNow.Add(5*time.Minute)), FirstLockHeartbeatSHA256: strings.Repeat("d", 64),
		PendingHarnessRef: pendingRef, PendingHarnessIntegritySHA256: pendingRef.RecordSHA256,
		AdoptedAt: fixtureNow.Add(6 * time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, continuationJSON, err := SealBootstrapContinuationV1(BootstrapContinuationV1{
		Schema: BootstrapContinuationSchemaV1, Project: envelope.Project, Environment: envelope.Environment,
		WorkflowID: envelope.WorkflowID, OperationID: envelope.OperationID, PlanID: envelope.PlanID,
		PlanV1Hash: envelope.PlanV1Hash, PlanDocumentSHA256: envelope.PlanDocumentSHA256,
		ContractHash: envelope.ContractHash, EnvelopeSHA256: envelope.EnvelopeSHA256,
		EnvelopeBindingSHA256: envelope.EnvelopeBindingSHA256, Sequence: 1, ApprovedBy: envelope.ApprovingHuman,
		ApprovalClass: domain.ApprovalSecuritySensitive, ApprovedAt: fixtureNow.Add(6 * time.Minute),
		ValidUntil: fixtureNow.Add(20 * time.Minute), AllowedAction: ContinuationForwardRepair,
	})
	if err != nil {
		t.Fatal(err)
	}
	return map[string]protocolDocumentFixture{
		"approval":     {approvalJSON, MaxBootstrapApprovalV2Bytes, func(value []byte) error { _, err := ParseBootstrapApprovalProofV2(value); return err }},
		"envelope":     {envelopeJSON, MaxBootstrapEnvelopeV2Bytes, func(value []byte) error { _, err := ParseBootstrapEnvelopeV2(value); return err }},
		"owner":        {ownerJSON, MaxBootstrapOwnerV1Bytes, func(value []byte) error { _, err := ParseBootstrapOwnerV1(value); return err }},
		"heartbeat":    {heartbeatJSON, MaxBootstrapHeartbeatV1Bytes, func(value []byte) error { _, err := ParseBootstrapHeartbeatV1(value); return err }},
		"claim":        {claimJSON, MaxBootstrapPhaseClaimV1Bytes, func(value []byte) error { _, err := ParseBootstrapPhaseClaimV1(value); return err }},
		"result":       {resultJSON, MaxBootstrapPhaseResultV1Bytes, func(value []byte) error { _, err := ParseBootstrapPhaseResultV1(value); return err }},
		"lock":         {lockJSON, MaxLockRecordV2Bytes, func(value []byte) error { _, err := ParseLockRecordV2(value); return err }},
		"adoption":     {adoptionJSON, MaxBootstrapLockAdoptedV1Bytes, func(value []byte) error { _, err := ParseBootstrapLockAdoptedV1(value); return err }},
		"continuation": {continuationJSON, MaxBootstrapContinuationV1Bytes, func(value []byte) error { _, err := ParseBootstrapContinuationV1(value); return err }},
	}
}
