// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

// This fixture uses the real immutable control store/claim writer. Only the
// provider process is doubled; no synthetic cleanup capability is manufactured.
func durableNetworkCleanupFixture(t *testing.T) (*control.NetworkCleanupClaim, NetworkTarget, time.Time, *control.MemoryAuditStore) {
	t.Helper()
	return durableNetworkResourceCleanupFixture(t, false)
}

func durableNetworkResourceCleanupFixture(t *testing.T, firewall bool) (*control.NetworkCleanupClaim, NetworkTarget, time.Time, *control.MemoryAuditStore) {
	t.Helper()
	kind := bootstrap.IntentNetwork
	if firewall {
		kind = bootstrap.IntentFirewall
	}
	return durableCleanupKindFixture(t, kind)
}

func durableCleanupKindFixture(t *testing.T, kind bootstrap.IntentKind) (*control.NetworkCleanupClaim, NetworkTarget, time.Time, *control.MemoryAuditStore) {
	t.Helper()
	firewall := kind == bootstrap.IntentFirewall
	ctx := context.Background()
	plan := storageFixturePlan(t)
	envelope := verifiedClaimEnvelope(t, plan)
	now := plan.Plan().CreatedAt.Add(2 * time.Minute)
	audit := control.NewMemoryAuditStoreWithClock(func() time.Time { return now })
	state := control.NewMemoryControlStoreWithClock(func() time.Time { return now })
	write := func(name control.AuditObjectName, encoded []byte, digest string) control.RecordRefV1 {
		descriptor, err := audit.Create(ctx, name, encoded)
		if err != nil {
			t.Fatal(err)
		}
		return control.RecordRefV1{Name: name.String(), Descriptor: control.ProviderDescriptor(descriptor), RecordSHA256: digest}
	}
	approval, encoded, err := control.SealBootstrapApprovalProofV2(envelope.Approval)
	if err != nil {
		t.Fatal(err)
	}
	approvalName, err := control.BootstrapApprovalObjectName(envelope.Environment, envelope.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	approvalRef := write(approvalName, encoded, approval.RecordSHA256)
	holder := control.BootstrapHolderV1{Account: storageTestAccount, WorkstationID: "ws-" + strings.Repeat("1", 32), Hostname: "worker.example.invalid", PID: 4242, SessionID: strings.Repeat("2", 32)}
	owner, encoded, err := control.SealBootstrapOwnerV1(control.BootstrapOwnerV1{Schema: control.BootstrapOwnerSchemaV1,
		Project: envelope.Project, Environment: envelope.Environment, WorkflowID: envelope.WorkflowID, OperationID: envelope.OperationID,
		PlanID: envelope.PlanID, PlanV1Hash: envelope.PlanV1Hash, PlanDocumentSHA256: envelope.PlanDocumentSHA256, ContractHash: envelope.ContractHash,
		EnvelopeSHA256: envelope.EnvelopeSHA256, EnvelopeBindingSHA256: envelope.EnvelopeBindingSHA256,
		Epoch: 1, Holder: holder, AuthorizationRef: approvalRef, StartPhase: string(domain.BootstrapLifecyclePrelockOwner)})
	if err != nil {
		t.Fatal(err)
	}
	ownerName, err := control.BootstrapOwnerObjectName(envelope.Environment, envelope.OperationID, 1)
	if err != nil {
		t.Fatal(err)
	}
	ownerRef := write(ownerName, encoded, owner.RecordSHA256)
	heartbeat, encoded, err := control.SealBootstrapHeartbeatV1(control.BootstrapHeartbeatV1{Schema: control.BootstrapHeartbeatSchemaV1,
		Project: envelope.Project, Environment: envelope.Environment, WorkflowID: envelope.WorkflowID, OperationID: envelope.OperationID,
		PlanID: envelope.PlanID, EnvelopeSHA256: envelope.EnvelopeSHA256, EnvelopeBindingSHA256: envelope.EnvelopeBindingSHA256,
		OwnerRef: ownerRef, Epoch: 1, HolderSessionID: holder.SessionID, Sequence: 1, EmittedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	heartbeatName, err := control.BootstrapHeartbeatObjectName(envelope.Environment, envelope.OperationID, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	heartbeatRef := write(heartbeatName, encoded, heartbeat.RecordSHA256)
	acquisition := strings.Repeat("3", 32)
	lock, err := control.NewHeldLockRecordV2(envelope, holder, acquisition, now, plan.Binding().ValidUntil, "0.0.0-test")
	if err != nil {
		t.Fatal(err)
	}
	lock, encoded, err = control.SealLockRecordV2(lock)
	if err != nil {
		t.Fatal(err)
	}
	lockName, err := control.LockObjectName(envelope.Environment)
	if err != nil {
		t.Fatal(err)
	}
	lockObject, err := state.Create(ctx, lockName, encoded)
	if err != nil {
		t.Fatal(err)
	}
	lockDescriptor := control.ProviderDescriptor(lockObject)
	authority := control.ClaimAuthorityV1{Kind: control.AuthorityLockV2, OwnerRef: ownerRef.Name, Owner: &ownerRef.Descriptor, OwnerSHA256: ownerRef.RecordSHA256,
		OwnerHeartbeatRef: heartbeatRef.Name, OwnerHeartbeat: &heartbeatRef.Descriptor, OwnerHeartbeatSHA256: heartbeatRef.RecordSHA256,
		OwnerEpoch: 1, HolderSessionID: holder.SessionID, LockRef: lockName.String(), Lock: &lockDescriptor, LockSHA256: lock.RecordSHA256, AcquisitionID: acquisition}
	preflight := verifiedClaimPreflight(t, now)
	step := "t1-network"
	if kind == bootstrap.IntentSubnet {
		step = "t2-subnet"
	}
	if firewall {
		step = "t4-firewall"
	}
	original := verifiedClaimForStep(t, plan, envelope, step, preflight).Record
	auth := control.StoragePhaseAuthorization{Phase: original.Phase, StepID: original.StepID, Attempt: 1, Authority: authority,
		ApprovalRef: approvalRef.Name, Approval: envelope.Approval, ExecutingIdentity: original.ExecutingIdentity,
		ObservationRevision: preflight.Revision(), ObservedAt: preflight.ObservedAt(), ObservationValidUntil: preflight.ValidUntil(),
		Resources: original.Resources, ClaimedAt: now}
	store, err := control.NewAuditProtocolStore(audit, envelope, state)
	if err != nil {
		t.Fatal(err)
	}
	creationClaim, err := store.CreateAndVerifyClaim(ctx, auth)
	if err != nil {
		t.Fatal(err)
	}
	original = creationClaim.Record
	resource := control.BootstrapResultResourceV1{ResourceID: original.Resources[0].ResourceID, ProviderID: original.Resources[0].ProviderID,
		Outcome: control.ResultUnknown, ObservedStateFingerprint: original.Resources[0].DesiredStateFingerprint,
		NetworkCreation: &control.BootstrapNetworkCreationV1{IncarnationID: networkIncarnation, CreationTime: now, OperationID: "2001",
			OperationName: "operation-example", InsertTime: now, EndTime: now, Routes: []control.BootstrapNetworkRouteV1{{IncarnationID: "3001",
				Name: "default-route-example", ProviderID: "projects/example-project/global/routes/default-route-example", CreationTime: now}}}}
	resources := []control.BootstrapResultResourceV1{resource}
	if kind == bootstrap.IntentSubnet {
		proof := resources[0].NetworkCreation
		proof.IncarnationID = subnetIncarnation
		proof.OperationID = "2002"
		proof.Routes = []control.BootstrapNetworkRouteV1{{IncarnationID: "3002", Name: "default-route-r-example", ProviderID: "projects/example-project/global/routes/default-route-r-example", CreationTime: now}}
	}
	if firewall {
		resources[0].NetworkCreation.IncarnationID = iapIncarnation
		resources[0].NetworkCreation.Routes = nil
		resources = append(resources, control.BootstrapResultResourceV1{ResourceID: original.Resources[1].ResourceID, ProviderID: original.Resources[1].ProviderID, Outcome: control.ResultUnknown, ObservedStateFingerprint: original.Resources[1].DesiredStateFingerprint})
	}
	writer, err := store.ArmResultWriter(creationClaim)
	if err != nil {
		t.Fatal(err)
	}
	_, err = writer.CreateAndVerifyResult(ctx, control.BootstrapPhaseResultV1{Schema: control.BootstrapPhaseResultSchemaV1,
		Project: envelope.Project, Environment: envelope.Environment, WorkflowID: envelope.WorkflowID, OperationID: envelope.OperationID,
		PlanID: envelope.PlanID, PlanV1Hash: envelope.PlanV1Hash, PlanDocumentSHA256: envelope.PlanDocumentSHA256, ContractHash: envelope.ContractHash,
		EnvelopeSHA256: envelope.EnvelopeSHA256, EnvelopeBindingSHA256: envelope.EnvelopeBindingSHA256, Phase: original.Phase, StepID: original.StepID, Attempt: 1,
		ClaimRef: creationClaim.Ref.Name, Claim: creationClaim.Ref.Descriptor, ClaimSHA256: original.RecordSHA256,
		CallIssued: true, Outcome: control.ResultUnknown, Resources: resources, ErrorClass: control.ResultErrorUnknown,
		NextLifecycleState: control.ResultRecoveryRequired, RecordedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	compensation := bootstrap.PermissionEvidence{Schema: bootstrap.PermissionEvidenceSchemaV2, Account: storageTestAccount, Project: envelope.Project, ObservedAt: now, ValidUntil: preflight.ValidUntil()}
	for _, intent := range plan.Intents() {
		if intent.StepID == auth.StepID {
			for _, permission := range intent.CompensationPermissions {
				compensation.Grants = append(compensation.Grants, bootstrap.PermissionGrant{PermissionRequirement: permission, Granted: true})
			}
		}
	}
	compensation.Revision, err = iamHashCanonical(compensation)
	if err != nil {
		t.Fatal(err)
	}
	var cleanup *control.NetworkCleanupClaim
	if firewall {
		cleanup, err = store.ClaimFirewallCleanup(ctx, auth, compensation, resource.ResourceID)
	} else if kind == bootstrap.IntentSubnet {
		cleanup, err = store.ClaimSubnetCleanup(ctx, auth, compensation)
	} else {
		cleanup, err = store.ClaimNetworkCleanup(ctx, auth, compensation)
	}
	if err != nil {
		t.Fatal(err)
	}
	return cleanup, NetworkTarget{Account: storageTestAccount, Configuration: validHarnessConfiguration(t), Preflight: preflight}, now, audit
}

func TestNetworkCleanupClaimConnectsImmutableIntentToNumericDeletion(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "canceled"}[canceled], func(t *testing.T) {
			claim, target, now, audit := durableNetworkCleanupFixture(t)
			script := networkDeleteScript()
			for i := range script {
				script[i].stdout = strings.ReplaceAll(script[i].stdout, fixedClock().Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
			}
			if canceled {
				script[7] = networkFakeStep{err: context.Canceled}
			}
			client, fake := testNetworkClient(t, script...)
			client.clock = func() time.Time { return now }
			result, err := client.CompensateNetworkClaim(context.Background(), claim, target)
			if canceled {
				if err == nil || result.VerifiedAbsent || result.Deletion != nil {
					t.Fatalf("cancellation promoted: %#v %v", result, err)
				}
			} else if err != nil || !result.VerifiedAbsent || result.Deletion == nil {
				t.Fatalf("cleanup: %#v %v", result, err)
			}
			if result.ResultRef.Descriptor.Generation == 0 {
				t.Fatal("no durable outcome")
			}
			found := false
			for _, name := range audit.Names() {
				if name == result.ResultRef.Name {
					found = true
				}
			}
			if !found {
				t.Fatal("outcome reference not in immutable storage")
			}
			deletes := 0
			for _, call := range fake.calls {
				if len(call) > 3 && call[2] == "delete" {
					deletes++
					if call[3] != networkIncarnation {
						t.Fatal("name-only delete")
					}
				}
			}
			if deletes != 1 {
				t.Fatalf("delete count %d", deletes)
			}
			before := len(fake.calls)
			_, retryErr := client.CompensateNetworkClaim(context.Background(), claim, target)
			if retryErr == nil || len(fake.calls) > before+7 {
				t.Fatal("consumed capability retried mutation")
			}
		})
	}
}

func TestNetworkCleanupClaimRejectsZeroCapabilityWithoutProvider(t *testing.T) {
	client, fake := testNetworkClient(t)
	for _, claim := range []*control.NetworkCleanupClaim{nil, {}} {
		_, err := client.CompensateNetworkClaim(context.Background(), claim, networkTarget(t))
		if !errors.Is(err, ErrNetworkRejected) || len(fake.calls) != 0 {
			t.Fatalf("unsealed capability: %v", err)
		}
	}
}
