// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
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
	for _, ambiguous := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "ambiguous transport"}[ambiguous], func(t *testing.T) {
			claim, target, now, audit := durableNetworkCleanupFixture(t)
			client, sdkConfig, calls := networkCleanupProcessFixture(t, claim, now, ambiguous)
			result, err := client.CompensateNetworkClaim(context.Background(), claim, target)
			if ambiguous {
				if err == nil || result.VerifiedAbsent || result.Deletion != nil {
					t.Fatalf("ambiguous response promoted: %#v %v", result, err)
				}
			} else if err != nil || !result.VerifiedAbsent || result.Deletion == nil {
				t.Fatalf("cleanup: %#v %v", result, err)
			}
			if result.SubmissionRef.Descriptor.Generation == 0 || result.ResultRef.Descriptor.Generation == 0 {
				t.Fatal("no durable submission or outcome")
			}
			found := map[string]bool{}
			for _, name := range audit.Names() {
				found[name] = true
			}
			if !found[result.SubmissionRef.Name] || !found[result.ResultRef.Name] {
				t.Fatal("submission or outcome absent from immutable storage")
			}
			first, readErr := os.ReadFile(calls)
			if readErr != nil || strings.Count(string(first), `"networkId":"1001"`) != 1 ||
				strings.Count(string(first), `"requestId":"`+mustCleanupRequestID(t, claim)+`"`) != 1 {
				t.Fatalf("numeric SDK dispatch missing or repeated: %v", readErr)
			}
			for _, call := range commandLog(t, sdkConfig) {
				if strings.Contains(call, " compute networks delete ") {
					t.Fatal("name-based gcloud deletion dispatched")
				}
			}
			_, retryErr := client.CompensateNetworkClaim(context.Background(), claim, target)
			after, readErr := os.ReadFile(calls)
			if retryErr == nil || readErr != nil || string(after) != string(first) {
				t.Fatal("consumed capability retried mutation")
			}
		})
	}
}

func TestSubnetCleanupClaimConnectsImmutableIntentToNumericDeletion(t *testing.T) {
	for _, fault := range []string{"success", "ambiguous transport", "replacement during readback"} {
		t.Run(fault, func(t *testing.T) {
			claim, target, now, audit := durableCleanupKindFixture(t, bootstrap.IntentSubnet)
			client, sdkConfig, calls := subnetCleanupProcessFixture(t, claim, now, fault)
			result, err := client.CompensateNetworkClaim(context.Background(), claim, target)
			if fault == "success" {
				if err != nil || !result.VerifiedAbsent || result.Deletion == nil || result.Deletion.IncarnationID != subnetIncarnation {
					t.Fatalf("subnet cleanup: %#v %v; commands: %v", result, err, commandLog(t, sdkConfig))
				}
			} else if err == nil || result.VerifiedAbsent || (fault == "ambiguous transport" && result.Deletion != nil) ||
				(fault == "replacement during readback" && (result.Deletion == nil || result.Deletion.OperationID != "4001")) {
				t.Fatalf("uncertain subnet cleanup promoted: %#v %v; commands: %v", result, err, commandLog(t, sdkConfig))
			}
			if result.SubmissionRef.Descriptor.Generation == 0 || result.ResultRef.Descriptor.Generation == 0 {
				t.Fatal("subnet submission or outcome not durable")
			}
			found := map[string]bool{}
			for _, name := range audit.Names() {
				found[name] = true
			}
			if !found[result.SubmissionRef.Name] || !found[result.ResultRef.Name] {
				t.Fatal("subnet submission or outcome absent from immutable storage")
			}
			first, readErr := os.ReadFile(calls)
			if readErr != nil || strings.Count(string(first), `"subnetId":"`+subnetIncarnation+`"`) != 1 ||
				strings.Count(string(first), `"requestId":"`+mustCleanupRequestID(t, claim)+`"`) != 1 ||
				!strings.Contains(string(first), subnetDeleteIDProgram) {
				t.Fatalf("numeric SDK subnet dispatch missing or repeated: %v", readErr)
			}
			for _, call := range commandLog(t, sdkConfig) {
				if strings.Contains(call, " compute networks subnets delete ") ||
					(strings.Contains(call, " compute networks subnets list ") &&
						!strings.Contains(call, "--format=json(id,name,region)")) {
					t.Fatal("subnet deletion used name or partial inventory", call)
				}
			}
			_, retryErr := client.CompensateNetworkClaim(context.Background(), claim, target)
			after, readErr := os.ReadFile(calls)
			if retryErr == nil || readErr != nil || string(after) != string(first) {
				t.Fatal("consumed subnet cleanup claim retried mutation")
			}
		})
	}
}

func TestSubnetCleanupClaimRejectsChangedRouteBeforeDispatch(t *testing.T) {
	claim, target, now, _ := durableCleanupKindFixture(t, bootstrap.IntentSubnet)
	client, sdkConfig, calls := subnetCleanupProcessFixture(t, claim, now, "success")
	scriptResponse(t, sdkConfig, "compute_routes_list.1", `[{"id":"3999","name":"default-route-r-example"}]`, 0)
	result, err := client.CompensateNetworkClaim(context.Background(), claim, target)
	if err == nil || result.VerifiedAbsent || result.Deletion != nil || result.SubmissionRef.Name != "" || result.ResultRef.Name != "" {
		t.Fatalf("changed route permitted cleanup: %#v %v", result, err)
	}
	if _, err := os.Stat(calls); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("changed route reached numeric provider dispatch", err)
	}
}

func subnetCleanupProcessFixture(t *testing.T, claim *control.NetworkCleanupClaim, now time.Time, fault string) (*NetworkClient, string, string) {
	t.Helper()
	reader, sdkConfig := testReadClient(t, "supported-version-586.0.0", 30*time.Second)
	if err := os.Mkdir(filepath.Join(sdkConfig, "responses"), 0o700); err != nil {
		t.Fatal(err)
	}
	boundary := reader.boundary
	python := filepath.Join(t.TempDir(), "python")
	calls := filepath.Join(t.TempDir(), "numeric-subnet-delete-calls")
	requestID := mustCleanupRequestID(t, claim)
	region := computeBase + "regions/us-central1"
	op := map[string]any{
		"kind": "compute#operation", "id": "4001", "name": "operation-deletion",
		"selfLink": region + "/operations/operation-deletion", "region": region,
		"targetId": subnetIncarnation, "targetLink": region + "/subnetworks/" + subnetIncarnation,
		"clientOperationId": requestID, "operationType": "delete", "user": networkTestAccount,
		"status": "DONE", "progress": 100, "insertTime": now, "startTime": now, "endTime": now,
	}
	operation, err := json.Marshal(op)
	if err != nil {
		t.Fatal(err)
	}
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
	script := "#!/bin/sh\n[ \"$1\" = -I ] || exit 10\n[ \"$2\" = -S ] || exit 10\n[ \"$3\" = -c ] || exit 10\nprintf '%s\\n' \"$4\" \"$5\" \"$6\" >> " + quote(calls) + "\n"
	if fault != "ambiguous transport" {
		script += "printf %s " + quote(string(operation)) + "\n"
	} else {
		script += "exit 23\n"
	}
	if err := os.WriteFile(python, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	info := map[string]any{"basic": map[string]string{"python_location": python, "python_version": "3.13.5 (main)", "version": "586.0.0"},
		"installation": map[string]string{"sdk_root": filepath.Dir(filepath.Dir(boundary.resolvedExecutable))}}
	infoJSON, err := json.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	scriptResponse(t, sdkConfig, "info", string(infoJSON), 0)
	at := fixedClock().Format(time.RFC3339Nano)
	issued := strings.ReplaceAll(subnetInsertionFixture(), at, now.Format(time.RFC3339Nano))
	scriptResponseSequence(t, sdkConfig, "compute_operations_list", issued, "[]")
	var routes []networkRouteWire
	if err := json.Unmarshal([]byte(subnetRoutesFixture()), &routes); err != nil || len(routes) != 2 {
		t.Fatal("subnet route fixture", err)
	}
	routes[1].CreationTimestamp = now
	originalRoute, err := json.Marshal(routes[1:])
	if err != nil {
		t.Fatal(err)
	}
	scriptResponseSequence(t, sdkConfig, "compute_routes_list", string(originalRoute), "[]", "[]")
	replacement := `[{"id":"9999","name":"ctrldb-test-subnet","region":"` + region + `"}]`
	if fault == "replacement during readback" {
		scriptResponseSequence(t, sdkConfig, "compute_networks_subnets_list", presentSubnet, "[]", replacement)
	} else {
		scriptResponseSequence(t, sdkConfig, "compute_networks_subnets_list", presentSubnet, "[]", "[]")
	}
	for _, key := range []string{"compute_instances_list", "compute_addresses_list", "compute_forwarding-rules_list", "compute_routers_list"} {
		scriptResponse(t, sdkConfig, key, "[]", 0)
	}
	scriptResponse(t, sdkConfig, "compute_operations_describe_operation-deletion", string(operation), 0)
	client, err := NewNetworkClient(NetworkClientOptions{GoogleCredentialsFile: filepath.Join(sdkConfig, "application_default_credentials.json"),
		CommandTimeout: 30 * time.Second, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	// Serve the official-client requests from the fixture config; the numeric
	// delete reaches the fixture interpreter as the legacy program did.
	client.googleIdentity = reader.googleIdentity
	return client, sdkConfig, calls
}

func TestNetworkCleanupClaimRejectsReplacementDuringAbsenceReadback(t *testing.T) {
	claim, target, now, _ := durableNetworkCleanupFixture(t)
	client, sdkConfig, calls := networkCleanupProcessFixture(t, claim, now, false)
	scriptResponse(t, sdkConfig, "compute_networks_list.2", `[{"id":"9999","name":"ctrldb-test-vpc"}]`, 0)
	result, err := client.CompensateNetworkClaim(context.Background(), claim, target)
	if err == nil || result.VerifiedAbsent || result.Deletion == nil || result.Deletion.OperationID != "4001" ||
		result.SubmissionRef.Descriptor.Generation == 0 || result.ResultRef.Descriptor.Generation == 0 {
		t.Fatalf("replacement was promoted or original operation lost: %#v %v", result, err)
	}
	first, err := os.ReadFile(calls)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.CompensateNetworkClaim(context.Background(), claim, target); err == nil {
		t.Fatal("replacement permitted retry")
	}
	after, err := os.ReadFile(calls)
	if err != nil || string(first) != string(after) {
		t.Fatal("replacement caused a second delete")
	}
}

func mustCleanupRequestID(t *testing.T, claim *control.NetworkCleanupClaim) string {
	t.Helper()
	record, err := claim.Record()
	if err != nil {
		t.Fatal(err)
	}
	return record.RequestID
}

func networkCleanupProcessFixture(t *testing.T, claim *control.NetworkCleanupClaim, now time.Time, ambiguous bool) (*NetworkClient, string, string) {
	t.Helper()
	reader, sdkConfig := testReadClient(t, "supported-version-586.0.0", 30*time.Second)
	if err := os.Mkdir(filepath.Join(sdkConfig, "responses"), 0o700); err != nil {
		t.Fatal(err)
	}
	boundary := reader.boundary
	python := filepath.Join(t.TempDir(), "python")
	calls := filepath.Join(t.TempDir(), "numeric-delete-calls")
	requestID := mustCleanupRequestID(t, claim)
	op := map[string]any{
		"kind": "compute#operation", "id": "4001", "name": "operation-deletion",
		"selfLink": computeBase + "global/operations/operation-deletion",
		"targetId": networkIncarnation, "targetLink": computeBase + "global/networks/" + networkIncarnation,
		"clientOperationId": requestID, "operationType": "delete", "user": networkTestAccount,
		"status": "DONE", "progress": 100, "insertTime": now, "startTime": now, "endTime": now,
	}
	operation, err := json.Marshal(op)
	if err != nil {
		t.Fatal(err)
	}
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
	script := "#!/bin/sh\n[ \"$1\" = -I ] || exit 10\n[ \"$2\" = -S ] || exit 10\n[ \"$3\" = -c ] || exit 10\nprintf '%s\\n' \"$4\" \"$5\" \"$6\" >> " + quote(calls) + "\n"
	if !ambiguous {
		script += "printf %s " + quote(string(operation)) + "\n"
	} else {
		script += "exit 23\n"
	}
	if err := os.WriteFile(python, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	info := map[string]any{"basic": map[string]string{"python_location": python, "python_version": "3.13.5 (main)", "version": "586.0.0"},
		"installation": map[string]string{"sdk_root": filepath.Dir(filepath.Dir(boundary.resolvedExecutable))}}
	infoJSON, err := json.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	scriptResponse(t, sdkConfig, "info", string(infoJSON), 0)
	issued := strings.ReplaceAll(networkInsertionFixture(), fixedClock().Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
	routes := strings.ReplaceAll(networkRoutesFixture(), fixedClock().Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
	network := strings.ReplaceAll(presentNetwork, fixedClock().Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
	scriptResponseSequence(t, sdkConfig, "compute_operations_list", issued, "[]")
	scriptResponseSequence(t, sdkConfig, "compute_routes_list", routes, "[]", "[]")
	scriptResponseSequence(t, sdkConfig, "compute_networks_list", network, "[]", "[]")
	for _, key := range []string{"compute_networks_subnets_list", "compute_routers_list", "compute_firewall-rules_list"} {
		scriptResponse(t, sdkConfig, key, "[]", 0)
	}
	scriptResponse(t, sdkConfig, "compute_operations_describe_operation-deletion", string(operation), 0)
	client, err := NewNetworkClient(NetworkClientOptions{GoogleCredentialsFile: filepath.Join(sdkConfig, "application_default_credentials.json"),
		CommandTimeout: 30 * time.Second, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	// Serve the official-client requests from the fixture config; the numeric
	// delete reaches the fixture interpreter as the legacy program did.
	client.googleIdentity = reader.googleIdentity
	return client, sdkConfig, calls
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
