// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

func permissionClaimFixture(t *testing.T) (*AuditProtocolStore, StoragePhaseAuthorization) {
	t.Helper()
	envelope := fixtureEnvelopeV2(t)
	now := envelope.SealedAt.Add(time.Second)
	store, err := NewAuditProtocolStore(NewMemoryAuditStoreWithClock(func() time.Time { return now }), envelope)
	if err != nil {
		t.Fatal(err)
	}
	intent := store.intents["k1a-audit-handoff"]
	approvalName, _ := BootstrapApprovalObjectName(envelope.Environment, envelope.OperationID)
	auth := StoragePhaseAuthorization{
		Phase: intent.Kind, StepID: intent.StepID, Attempt: 1, Authority: ClaimAuthorityV1{Kind: AuthorityApproval},
		ApprovalRef: approvalName.String(), Approval: envelope.Approval, ExecutingIdentity: intent.ExecutingIdentity,
		ObservationRevision: repeatHex("c"), ObservedAt: now, ObservationValidUntil: now.Add(time.Minute), ClaimedAt: now,
	}
	for _, id := range intent.ResourceIDs {
		for _, resource := range envelope.ExpectedObservations {
			if resource.ResourceID == id {
				auth.Resources = append(auth.Resources, resource)
			}
		}
	}
	proof := bootstrap.PermissionEvidence{Schema: bootstrap.PermissionEvidenceSchemaV2, Account: envelope.ApprovingHuman, Project: envelope.Project,
		ObservedAt: now, ValidUntil: now.Add(30 * time.Second)}
	for _, permission := range intent.ForwardPermissions {
		proof.Grants = append(proof.Grants, bootstrap.PermissionGrant{PermissionRequirement: permission, Granted: true})
	}
	proof.Revision, err = hashCanonicalJSON(proof)
	if err != nil {
		t.Fatal(err)
	}
	auth.PermissionEvidence = &proof
	return store, auth
}

func TestDurableClaimPinsFreshPermissionEvidence(t *testing.T) {
	store, auth := permissionClaimFixture(t)
	claim, err := store.CreateAndVerifyClaim(context.Background(), auth)
	if err != nil {
		t.Fatal(err)
	}
	if claim.Record.PermissionEvidence == nil || claim.Record.PermissionEvidence.Revision != auth.PermissionEvidence.Revision ||
		claim.Record.EvidenceValidUntil() != auth.PermissionEvidence.ValidUntil {
		t.Fatal("permission evidence not bound")
	}
	auth.PermissionEvidence.Grants[0].Granted = false
	if !claim.Record.PermissionEvidence.Grants[0].Granted {
		t.Fatal("claim aliases caller evidence")
	}
	parsed, err := ParseBootstrapPhaseClaimV1(claim.Bytes)
	if err != nil || parsed.PermissionEvidence == nil || !parsed.PermissionEvidence.Grants[0].Granted {
		t.Fatal("durable permission evidence unreadable")
	}
	legacy := parsed
	legacy.PermissionEvidence = nil
	legacy, encoded, err := SealBootstrapPhaseClaimV1(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseBootstrapPhaseClaimV1(encoded); err != nil || legacy.EvidenceValidUntil() != legacy.ObservationValidUntil {
		t.Fatal("legacy evidence changed")
	}
}

func TestClaimPermissionAdmissionRejectsRehashedForeignEvidenceBeforeWrite(t *testing.T) {
	for _, fault := range []string{"resource", "principal", "step", "denied", "expired", "before observation", "extra", "revision"} {
		t.Run(fault, func(t *testing.T) {
			store, auth := permissionClaimFixture(t)
			proof := auth.PermissionEvidence
			switch fault {
			case "resource":
				proof.Grants[0].ResourceName += "-foreign"
				proof.Grants[0].FullResourceName += "-foreign"
			case "principal":
				proof.Grants[0].Principal = "foreign@example.invalid"
			case "step":
				proof.Grants[0].StepID = "t1-network"
			case "denied":
				proof.Grants[0].Granted = false
			case "expired":
				proof.ValidUntil = auth.ClaimedAt
			case "before observation":
				proof.ObservedAt = auth.ObservedAt.Add(-time.Second)
			case "extra":
				proof.Grants = append(proof.Grants, proof.Grants[0])
			}
			proof.Revision = ""
			proof.Revision, _ = hashCanonicalJSON(*proof)
			if fault == "revision" {
				proof.Revision = repeatHex("f")
			}
			if _, err := store.CreateAndVerifyClaim(context.Background(), auth); err == nil {
				t.Fatal("foreign permission evidence admitted")
			}
			prefix, _ := BootstrapClaimsPrefix(store.envelope.Environment, store.envelope.OperationID)
			names, err := store.evidence.List(context.Background(), prefix)
			if err != nil || len(names) != 0 {
				t.Fatal("rejected evidence wrote a claim")
			}
		})
	}
}

// The fixture derives only the requested sealed catalogue; production uses IAM.
type coordinatorPermissionProver struct{ clock func() time.Time }

func (prover coordinatorPermissionProver) ProveStepPermissions(_ context.Context, plan bootstrap.CompiledPlan, step string) (bootstrap.PermissionEvidence, error) {
	now := prover.clock()
	proof := bootstrap.PermissionEvidence{Schema: bootstrap.PermissionEvidenceSchemaV2, Account: plan.Plan().Principal, Project: plan.Plan().ProjectID, ObservedAt: now, ValidUntil: now.Add(time.Minute)}
	for _, intent := range plan.Intents() {
		if intent.StepID == step {
			for _, requirement := range intent.ForwardPermissions {
				proof.Grants = append(proof.Grants, bootstrap.PermissionGrant{PermissionRequirement: requirement, Granted: true})
			}
		}
	}
	var err error
	proof.Revision, err = hashCanonicalJSON(proof)
	return proof, err
}

type permissionProverFunc func(context.Context, bootstrap.CompiledPlan, string) (bootstrap.PermissionEvidence, error)

func (fn permissionProverFunc) ProveStepPermissions(ctx context.Context, plan bootstrap.CompiledPlan, step string) (bootstrap.PermissionEvidence, error) {
	return fn(ctx, plan, step)
}

func TestCoordinatorPermissionFailureWritesNoClaim(t *testing.T) {
	for _, fault := range []string{"denied", "foreign", "expired", "cancelled", "observation expired"} {
		t.Run(fault, func(t *testing.T) {
			coordinator, audit, _, _ := terminalCoordinatorFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			original := coordinator.options.PermissionProver
			coordinator.options.PermissionProver = permissionProverFunc(func(ctx context.Context, plan bootstrap.CompiledPlan, step string) (bootstrap.PermissionEvidence, error) {
				proof, err := original.ProveStepPermissions(ctx, plan, step)
				if err != nil {
					return proof, err
				}
				switch fault {
				case "denied":
					return bootstrap.PermissionEvidence{}, errors.New("permission denied")
				case "foreign":
					proof.Grants[0].ResourceName += "-foreign"
					proof.Grants[0].FullResourceName += "-foreign"
				case "expired":
					proof.ValidUntil = proof.ObservedAt
				case "cancelled":
					cancel()
				case "observation expired":
					expired := proof.ObservedAt.Add(10 * time.Minute)
					coordinator.options.Clock = func() time.Time { return expired }
				}
				proof.Revision = ""
				proof.Revision, err = hashCanonicalJSON(proof)
				return proof, err
			})
			_, err := coordinator.Run(ctx)
			if err == nil {
				t.Fatal("permission failure admitted")
			}
			prefix, _ := BootstrapClaimsPrefix(coordinator.options.Envelope.Environment, coordinator.options.Envelope.OperationID)
			names, err := audit.List(context.Background(), prefix)
			if err != nil || len(names) != 0 {
				t.Fatalf("rejected proof wrote claims: %v %v", names, err)
			}

		})
	}
}

func TestClaimCannotPredateItsApproval(t *testing.T) {
	store, auth := permissionClaimFixture(t)
	claim, err := store.CreateAndVerifyClaim(context.Background(), auth)
	if err != nil {
		t.Fatal(err)
	}
	record := claim.Record
	record.Approval.ApprovedAt = record.ClaimedAt.Add(time.Second)
	record.Approval, _, err = SealBootstrapApprovalProofV2(record.Approval)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := SealBootstrapPhaseClaimV1(record); err == nil {
		t.Fatal("claim predating approval accepted")
	}
}

func TestStagedControlPermissionDenialStopsAtItsOwnBoundary(t *testing.T) {
	for _, deniedStep := range []string{"k2c-control-create", "k2-control-bucket"} {
		t.Run(deniedStep, func(t *testing.T) {
			coordinator, audit, _, _ := terminalCoordinatorFixture(t, true)
			original := coordinator.options.PermissionProver
			coordinator.options.PermissionProver = permissionProverFunc(func(ctx context.Context, plan bootstrap.CompiledPlan, step string) (bootstrap.PermissionEvidence, error) {
				if step == deniedStep {
					return bootstrap.PermissionEvidence{}, errors.New("permission denied")
				}
				return original.ProveStepPermissions(ctx, plan, step)
			})
			result, err := coordinator.Run(context.Background())
			if err == nil || result.Status != "RECOVERY_REQUIRED" {
				t.Fatalf("denial admitted: %s %v", result.Status, err)
			}
			buckets := coordinator.options.MutationPort.(*coordinatorBucketPorts)
			if buckets.controlConfigured {
				t.Fatal("configuration ran after denied proof")
			}
			if buckets.controlCreated != (deniedStep == "k2-control-bucket") {
				t.Fatal("creation crossed its permission boundary")
			}
			name, err := BootstrapClaimObjectName(coordinator.options.Envelope.Environment, coordinator.options.Envelope.OperationID, deniedStep, 1)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := audit.Read(context.Background(), name); !errors.Is(err, ErrObjectNotFound) {
				t.Fatalf("denied step wrote claim: %v", err)
			}
		})
	}
}

func TestStagedObjectPermissionClaimRejectsRehashedForeignContext(t *testing.T) {
	for _, fault := range []string{"bucket lookup", "object name", "bucket context"} {
		t.Run(fault, func(t *testing.T) {
			coordinator, audit, _, _ := terminalCoordinatorFixture(t, true)
			original := coordinator.options.PermissionProver
			coordinator.options.PermissionProver = permissionProverFunc(func(ctx context.Context, plan bootstrap.CompiledPlan, step string) (bootstrap.PermissionEvidence, error) {
				proof, err := original.ProveStepPermissions(ctx, plan, step)
				if err != nil || step != "k2l-bootstrap-lock" {
					return proof, err
				}
				changed := false
				for index := range proof.Grants {
					grant := &proof.Grants[index]
					if grant.ResourceType != "storage.googleapis.com/Object" {
						continue
					}
					switch fault {
					case "bucket lookup":
						grant.FullResourceName += "-foreign"
					case "object name":
						grant.ResourceName += "-foreign"
					case "bucket context":
						grant.ResourceName = "projects/_/buckets/example-bucket"
						grant.ResourceType = "storage.googleapis.com/Bucket"
						grant.FullResourceName = "//storage.googleapis.com/" + grant.ResourceName
					}
					changed = true
					break
				}
				if !changed {
					t.Fatal("fixture has no exact object permission")
				}
				proof.Revision = ""
				proof.Revision, err = hashCanonicalJSON(proof)
				return proof, err
			})
			result, err := coordinator.Run(context.Background())
			if err == nil || result.Status != "RECOVERY_REQUIRED" {
				t.Fatal("foreign context admitted", result.Status, err)
			}
			name, err := BootstrapClaimObjectName(coordinator.options.Envelope.Environment, coordinator.options.Envelope.OperationID, "k2l-bootstrap-lock", 1)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := audit.Read(context.Background(), name); !errors.Is(err, ErrObjectNotFound) {
				t.Fatal("foreign context wrote a claim", err)
			}
		})
	}
}
