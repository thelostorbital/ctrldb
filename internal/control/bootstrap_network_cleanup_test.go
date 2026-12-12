// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

type cleanupNetworkLifecycle struct {
	terminalHookLifecycle
	cleanupStep string
}

func (port *cleanupNetworkLifecycle) ExecuteClaimedStep(ctx context.Context, claim VerifiedPhaseClaim) (ClaimedStepObservation, error) {
	step := port.cleanupStep
	if step == "" {
		step = "t1-network"
	}
	if claim.Record.StepID != step {
		return port.coordinatorLifecyclePort.ExecuteClaimedStep(ctx, claim)
	}
	var resources []BootstrapResultResourceV1
	for _, expected := range claim.Record.Resources {
		resource := coordinatorResultResource(expected, ResultUnknown)
		resource.NetworkCreation = networkEvidenceFixture(claim.Record.ClaimedAt)
		if claim.Record.Phase == bootstrap.IntentFirewall {
			resource.NetworkCreation.Routes = nil
		}
		resources = append(resources, resource)
	}
	return ClaimedStepObservation{Resources: resources}, context.Canceled
}

func cleanupStoreFixture(t *testing.T, staged ...bool) (*AuditProtocolStore, *MemoryAuditStore, *MemoryControlStore, StoragePhaseAuthorization, func() time.Time) {
	t.Helper()
	return cleanupResourceStoreFixture(t, "t1-network", staged...)
}

func cleanupResourceStoreFixture(t *testing.T, step string, staged ...bool) (*AuditProtocolStore, *MemoryAuditStore, *MemoryControlStore, StoragePhaseAuthorization, func() time.Time) {
	t.Helper()
	coordinator, audit, state, lifecycle := terminalCoordinatorFixture(t, staged...)
	if len(staged) > 0 && staged[0] {
		lifecycle.observeHook = func(ctx context.Context, step string) error {
			if step != "k1b-audit-retention-lock" {
				return nil
			}
			lifecycle.advance(2 * time.Minute)
			_, err := coordinator.manager.RenewNow(ctx)
			return err
		}
	}
	coordinator.options.LifecyclePort = &cleanupNetworkLifecycle{terminalHookLifecycle: *lifecycle, cleanupStep: step}
	if _, err := coordinator.Run(context.Background()); !errors.Is(err, ErrBootstrapRecoveryRequired) {
		t.Fatalf("expected partial creation: %v", err)
	}
	envelope := coordinator.options.Envelope
	name, err := BootstrapClaimObjectName(envelope.Environment, envelope.OperationID, step, 1)
	if err != nil {
		t.Fatal(err)
	}
	object, err := audit.Read(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	original, err := ParseBootstrapPhaseClaimV1(object.Content)
	if err != nil {
		t.Fatal(err)
	}
	authorization := StoragePhaseAuthorization{Phase: original.Phase, StepID: original.StepID, Attempt: original.Attempt,
		Authority: original.Authority, ApprovalRef: original.ApprovalRef, Approval: original.Approval, ExecutingIdentity: original.ExecutingIdentity,
		ObservationRevision: original.ObservationRevision, ObservedAt: original.ObservedAt, ObservationValidUntil: original.ObservationValidUntil,
		Resources: original.Resources, PermissionEvidence: cloneClaimPermissionEvidence(original.PermissionEvidence), ClaimedAt: coordinator.options.Clock()}
	store, err := NewAuditProtocolStore(audit, envelope, state)
	if err != nil {
		t.Fatal(err)
	}
	return store, audit, state, authorization, coordinator.options.Clock
}

func recordCleanupSubmissionFixture(t *testing.T, claim *NetworkCleanupClaim, now time.Time, completed bool) RecordRefV1 {
	t.Helper()
	submission := NetworkCleanupSubmission{DispatchedAt: now, ReceivedAt: now, TransportSucceeded: completed}
	if completed {
		submission.OperationID, submission.OperationName, submission.OperationStatus = "4001", "operation-deletion", "DONE"
		submission.InsertTime, submission.EndTime = &now, &now
		submission.ResponseSHA256 = strings.Repeat("a", 64)
	}
	ref, err := claim.RecordSubmission(context.Background(), submission, now)
	if err != nil {
		t.Fatal(err)
	}
	return ref
}

func TestNetworkCleanupIntentIsDurableBoundAndSingleUse(t *testing.T) {
	store, audit, state, auth, clock := cleanupStoreFixture(t)
	claim, err := store.ClaimNetworkCleanup(context.Background(), auth, cleanupPermissionFixture(t, store, auth))
	if err != nil {
		t.Fatal(err)
	}
	record, err := claim.Record()
	if err != nil || record.Resource.NetworkCreation.IncarnationID != "1001" {
		t.Fatalf("claim: %#v %v", record, err)
	}
	// Record returns a detached copy; the provider caller cannot substitute IDs.
	record.Resource.NetworkCreation.IncarnationID = "9999"
	again, err := claim.Record()
	if err != nil || again.Resource.NetworkCreation.IncarnationID != "1001" {
		t.Fatal("mutable cleanup capability")
	}
	if _, err := store.ClaimNetworkCleanup(context.Background(), auth, cleanupPermissionFixture(t, store, auth)); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("re-adopted intent: %v", err)
	}
	if _, err := claim.RecordOutcome(context.Background(), NetworkCleanupOutcome{}, clock()); err == nil {
		t.Fatal("outcome before dispatch")
	}
	var successes int
	var mu sync.Mutex
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if claim.BeginDispatch(context.Background(), clock()) == nil {
				mu.Lock()
				successes++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if successes != 1 {
		t.Fatalf("%d dispatch capabilities", successes)
	}
	at := clock()
	if _, err := claim.RecordOutcome(context.Background(), NetworkCleanupOutcome{}, at); err == nil {
		t.Fatal("outcome without durable original submission")
	}
	submissionRef := recordCleanupSubmissionFixture(t, claim, at, true)
	if _, err := claim.RecordSubmission(context.Background(), NetworkCleanupSubmission{}, at); err == nil {
		t.Fatal("original submission overwritten")
	}
	ref, err := claim.RecordOutcome(context.Background(), NetworkCleanupOutcome{VerifiedAbsent: true, OperationID: "4001",
		OperationName: "operation-deletion", InsertTime: &at, EndTime: &at}, clock())
	if err != nil {
		t.Fatal(err)
	}
	resultName, err := networkCleanupObjectName(auth.Approval.Environment, auth.Approval.OperationID, auth.Resources[0].ResourceID, true)
	if err != nil {
		t.Fatal(err)
	}
	object, err := audit.Read(context.Background(), resultName)
	if err != nil || ProviderDescriptor(object.Descriptor) != ref.Descriptor {
		t.Fatalf("result durability: %v", err)
	}
	result, err := ParseBootstrapNetworkCleanupResultV1(object.Content)
	if err != nil || !result.Outcome.VerifiedAbsent || result.IncarnationID != "1001" || result.Submission == nil || *result.Submission != submissionRef {
		t.Fatalf("result: %#v %v", result, err)
	}
	if _, err := claim.RecordOutcome(context.Background(), NetworkCleanupOutcome{}, clock()); err == nil {
		t.Fatal("outcome overwritten")
	}
	lock, err := state.Read(context.Background(), mustLockObjectName(t, auth.Approval.Environment))
	if err != nil {
		t.Fatal(err)
	}
	held, err := ParseLockRecordV2(lock.Content)
	if err != nil || held.State != LockStateHeld {
		t.Fatal("cleanup silently released ownership")
	}
}

func TestNetworkCleanupRejectsStaleCorruptAndForeignEvidence(t *testing.T) {
	store, audit, _, auth, clock := cleanupStoreFixture(t)
	claim, err := store.ClaimNetworkCleanup(context.Background(), auth, cleanupPermissionFixture(t, store, auth))
	if err != nil {
		t.Fatal(err)
	}
	for _, hostile := range [][]byte{
		bytes.Replace(claim.encoded, []byte(`"incarnationId":"1001"`), []byte(`"incarnationId":"9999"`), 1),
		bytes.Replace(claim.encoded, []byte(`"incarnationId":"1001"`), []byte(`"incarnationId":"1001","incarnationId":"9999"`), 1),
		append(append([]byte(nil), claim.encoded...), []byte("{}")...),
	} {
		if _, err := ParseBootstrapNetworkCleanupV1(hostile); err == nil {
			t.Fatal("corrupt cleanup accepted")
		}
	}
	if err := claim.BeginDispatch(context.Background(), auth.ObservationValidUntil); err == nil {
		t.Fatal("stale dispatch")
	}
	name, err := networkCleanupObjectName(auth.Approval.Environment, auth.Approval.OperationID, auth.Resources[0].ResourceID, false)
	if err != nil {
		t.Fatal(err)
	}
	replaceTerminalAuditBytes(t, audit, name, []byte(`{}`))
	if err := claim.BeginDispatch(context.Background(), clock()); err == nil {
		t.Fatal("changed remote intent accepted")
	}
}

func TestNetworkCleanupKeepsUnknownOutcomeAfterCancellation(t *testing.T) {
	store, audit, _, auth, clock := cleanupStoreFixture(t)
	claim, err := store.ClaimNetworkCleanup(context.Background(), auth, cleanupPermissionFixture(t, store, auth))
	if err != nil {
		t.Fatal(err)
	}
	if err := claim.BeginDispatch(context.Background(), clock()); err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	recordCleanupSubmissionFixture(t, claim, clock(), false)
	ref, err := claim.RecordOutcome(context.WithoutCancel(canceled), NetworkCleanupOutcome{}, clock())
	if err != nil {
		t.Fatal(err)
	}
	name, err := networkCleanupObjectName(auth.Approval.Environment, auth.Approval.OperationID, auth.Resources[0].ResourceID, true)
	if err != nil {
		t.Fatal(err)
	}
	object, err := audit.Read(context.Background(), name)
	if err != nil || ref.Descriptor != ProviderDescriptor(object.Descriptor) {
		t.Fatal("unknown outcome not persisted")
	}
	record, err := ParseBootstrapNetworkCleanupResultV1(object.Content)
	if err != nil || record.Outcome.VerifiedAbsent || record.Outcome.OperationID != "" {
		t.Fatalf("uncertainty promoted: %#v %v", record, err)
	}
	if err := claim.BeginDispatch(context.Background(), clock()); err == nil {
		t.Fatal("unknown deletion retried")
	}
}

func TestNetworkCleanupSubmissionBindsFinalOperation(t *testing.T) {
	store, _, _, auth, clock := cleanupStoreFixture(t)
	claim, err := store.ClaimNetworkCleanup(context.Background(), auth, cleanupPermissionFixture(t, store, auth))
	if err != nil {
		t.Fatal(err)
	}
	if err := claim.BeginDispatch(context.Background(), clock()); err != nil {
		t.Fatal(err)
	}
	at := clock()
	wrong := NetworkCleanupSubmission{DispatchedAt: at, ReceivedAt: at, ResponseSHA256: strings.Repeat("a", 64),
		OperationID: "4001", OperationName: "operation-deletion", OperationStatus: "DONE", InsertTime: &at, EndTime: &at,
		TransportSucceeded: true}
	wrong.InsertTime = new(time.Time)
	*wrong.InsertTime = at.Add(time.Second)
	if _, err := claim.RecordSubmission(context.Background(), wrong, at); err == nil {
		t.Fatal("future provider operation accepted")
	}
	recordCleanupSubmissionFixture(t, claim, at, true)
	for _, changed := range []NetworkCleanupOutcome{
		{VerifiedAbsent: true, OperationID: "4002", OperationName: "operation-deletion", InsertTime: &at, EndTime: &at},
		{VerifiedAbsent: true, OperationID: "4001", OperationName: "replacement-operation", InsertTime: &at, EndTime: &at},
		{VerifiedAbsent: true, OperationID: "4001", OperationName: "operation-deletion", InsertTime: &at},
	} {
		if _, err := claim.RecordOutcome(context.Background(), changed, clock()); err == nil {
			t.Fatal("foreign or incomplete operation promoted")
		}
	}
	if _, err := claim.RecordOutcome(context.Background(), NetworkCleanupOutcome{VerifiedAbsent: true,
		OperationID: "4001", OperationName: "operation-deletion", InsertTime: &at, EndTime: &at}, clock()); err != nil {
		t.Fatal(err)
	}
}

func TestNetworkCleanupRefusesLostLockBeforeDispatch(t *testing.T) {
	store, _, state, auth, clock := cleanupStoreFixture(t)
	claim, err := store.ClaimNetworkCleanup(context.Background(), auth, cleanupPermissionFixture(t, store, auth))
	if err != nil {
		t.Fatal(err)
	}
	name := mustLockObjectName(t, auth.Approval.Environment)
	object, err := state.Read(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := ParseLockRecordV2(object.Content)
	if err != nil {
		t.Fatal(err)
	}
	released, err := ReleasedLockRecordV2(lock, "0.0.0-test")
	if err != nil {
		t.Fatal(err)
	}
	_, data, err := SealLockRecordV2(released)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := state.CompareAndSwap(context.Background(), name, object.Descriptor.Generation, data); err != nil {
		t.Fatal(err)
	}
	if err := claim.BeginDispatch(context.Background(), clock()); err == nil {
		t.Fatal("dispatch without held lock")
	}
}

func TestNetworkCleanupRefusesOriginalEvidenceOutsideOwnership(t *testing.T) {
	for _, field := range []string{"absent proof", "incomplete routes", "wrong provider", "creation before claim", "wrong holder"} {
		t.Run(field, func(t *testing.T) {
			store, audit, _, auth, _ := cleanupStoreFixture(t)
			resultName, err := BootstrapResultObjectName(auth.Approval.Environment, auth.Approval.OperationID, auth.StepID, auth.Attempt)
			if err != nil {
				t.Fatal(err)
			}
			object, err := audit.Read(context.Background(), resultName)
			if err != nil {
				t.Fatal(err)
			}
			result, err := ParseBootstrapPhaseResultV1(object.Content)
			if err != nil {
				t.Fatal(err)
			}
			switch field {
			case "absent proof":
				result.Resources[0].NetworkCreation = nil
			case "incomplete routes":
				result.Resources[0].NetworkCreation.Routes = nil
			case "wrong provider":
				result.Resources[0].ProviderID = "projects/example-project/global/networks/foreign-network"
			case "creation before claim":
				result.Resources[0].NetworkCreation.CreationTime = auth.ObservedAt
			case "wrong holder":
				auth.Authority.HolderSessionID = "ffffffffffffffffffffffffffffffff"
			}
			_, data, err := SealBootstrapPhaseResultV1(result)
			if err != nil {
				t.Fatal(err)
			}
			replaceTerminalAuditBytes(t, audit, resultName, data)
			if claim, err := store.ClaimNetworkCleanup(context.Background(), auth, cleanupPermissionFixture(t, store, auth)); err == nil || claim != nil {
				t.Fatal("unowned cleanup claim issued")
			}
		})
	}
}

type cleanupAmbiguousAudit struct {
	*MemoryAuditStore
	failResult, failSubmission bool
}

func (store *cleanupAmbiguousAudit) Create(ctx context.Context, name AuditObjectName, content []byte) (ObjectDescriptor, error) {
	descriptor, err := store.MemoryAuditStore.Create(ctx, name, content)
	suffix := "-claim.json"
	if store.failResult {
		suffix = "-result.json"
	} else if store.failSubmission {
		suffix = "-submission.json"
	}
	if err == nil && bytes.Contains([]byte(name.String()), []byte("/cleanup/")) && bytes.HasSuffix([]byte(name.String()), []byte(suffix)) {
		return ObjectDescriptor{}, errors.New("ambiguous synthetic upload")
	}
	return descriptor, err
}

func TestNetworkCleanupNeverAdoptsAmbiguousSubmission(t *testing.T) {
	store, audit, _, auth, clock := cleanupStoreFixture(t)
	store.audit = &cleanupAmbiguousAudit{MemoryAuditStore: audit, failSubmission: true}
	claim, err := store.ClaimNetworkCleanup(context.Background(), auth, cleanupPermissionFixture(t, store, auth))
	if err != nil {
		t.Fatal(err)
	}
	if err := claim.BeginDispatch(context.Background(), clock()); err != nil {
		t.Fatal(err)
	}
	unknown := NetworkCleanupSubmission{DispatchedAt: clock(), ReceivedAt: clock()}
	if _, err := claim.RecordSubmission(context.Background(), unknown, clock()); err == nil {
		t.Fatal("ambiguous submission reported durable")
	}
	if _, err := claim.RecordSubmission(context.Background(), unknown, clock()); err == nil {
		t.Fatal("ambiguous submission retried")
	}
	if _, err := claim.RecordOutcome(context.Background(), NetworkCleanupOutcome{}, clock()); err == nil {
		t.Fatal("unverified submission promoted to result")
	}
	if err := claim.BeginDispatch(context.Background(), clock()); err == nil {
		t.Fatal("deletion retried after ambiguous submission")
	}
}

func TestNetworkCleanupNeverAdoptsAmbiguousJournalWrite(t *testing.T) {
	for _, failResult := range []bool{false, true} {
		store, audit, _, auth, clock := cleanupStoreFixture(t)
		store.audit = &cleanupAmbiguousAudit{MemoryAuditStore: audit, failResult: failResult}
		claim, err := store.ClaimNetworkCleanup(context.Background(), auth, cleanupPermissionFixture(t, store, auth))
		if !failResult {
			if err == nil || claim != nil {
				t.Fatal("ambiguous intent conferred mutation authority")
			}
			if _, err := store.ClaimNetworkCleanup(context.Background(), auth, cleanupPermissionFixture(t, store, auth)); !errors.Is(err, ErrPreconditionFailed) {
				t.Fatalf("adopted ambiguous intent: %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := claim.BeginDispatch(context.Background(), clock()); err != nil {
			t.Fatal(err)
		}
		if _, err := claim.RecordOutcome(context.Background(), NetworkCleanupOutcome{}, clock()); err == nil {
			t.Fatal("ambiguous result reported verified")
		}
		if _, err := claim.RecordOutcome(context.Background(), NetworkCleanupOutcome{}, clock()); err == nil {
			t.Fatal("ambiguous result retried")
		}
		if err := claim.BeginDispatch(context.Background(), clock()); err == nil {
			t.Fatal("delete retried after ambiguous result write")
		}
	}
}

func TestCleanBootstrapCannotIgnoreCompensationRecords(t *testing.T) {
	coordinator, audit, state, _ := terminalCoordinatorFixture(t)
	if _, err := coordinator.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	envelope := coordinator.options.Envelope
	name, err := networkCleanupObjectName(envelope.Environment, envelope.OperationID, "test-network", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := audit.Create(context.Background(), name, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	// Even corrupt/unknown cleanup content blocks clean completion; a known
	// compensating operation requires explicit recovery investigation.
	if _, err := ReconstructCleanBootstrapV2(context.Background(), audit, state, envelope); err == nil {
		t.Fatal("clean terminal reconstruction ignored a cleanup intent")
	}
}

func TestNetworkCleanupRequiresFreshDeletePermissions(t *testing.T) {
	store, audit, _, auth, _ := cleanupStoreFixture(t)
	if _, err := store.ClaimNetworkCleanup(context.Background(), auth, bootstrap.PermissionEvidence{}); err == nil {
		t.Fatal("cleanup admitted without fresh delete permission proof")
	}
	name, err := networkCleanupObjectName(auth.Approval.Environment, auth.Approval.OperationID, auth.Resources[0].ResourceID, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := audit.Read(context.Background(), name); err == nil {
		t.Fatal("unauthorized cleanup intent persisted")
	}
}

func cleanupPermissionFixture(t *testing.T, store *AuditProtocolStore, auth StoragePhaseAuthorization) bootstrap.PermissionEvidence {
	t.Helper()
	proof := bootstrap.PermissionEvidence{Schema: bootstrap.PermissionEvidenceSchemaV2, Account: auth.Approval.ApprovedBy, Project: store.envelope.Project, ObservedAt: auth.ObservedAt, ValidUntil: auth.ObservationValidUntil}
	for _, permission := range store.intents[auth.StepID].CompensationPermissions {
		proof.Grants = append(proof.Grants, bootstrap.PermissionGrant{PermissionRequirement: permission, Granted: true})
	}
	var err error
	proof.Revision, err = hashCanonicalJSON(proof)
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

func TestNetworkCleanupRejectsWrongDeleteProofBeforeIntent(t *testing.T) {
	for _, fault := range []string{"forward", "denied", "expired", "principal", "resource", "deferred", "stale observation"} {
		t.Run(fault, func(t *testing.T) {
			store, audit, _, auth, _ := cleanupStoreFixture(t)
			proof := cleanupPermissionFixture(t, store, auth)
			switch fault {
			case "forward":
				proof.Grants = nil
				for _, p := range store.intents[auth.StepID].ForwardPermissions {
					proof.Grants = append(proof.Grants, bootstrap.PermissionGrant{PermissionRequirement: p, Granted: true})
				}
			case "denied":
				proof.Grants[0].Granted = false
			case "expired":
				proof.ValidUntil = auth.ClaimedAt
			case "principal":
				proof.Grants[0].Principal = "foreign@example.invalid"
			case "resource":
				proof.Grants[0].ResourceName += "-foreign"
			case "deferred":
				proof.Deferred = []bootstrap.PermissionRequirement{proof.Grants[0].PermissionRequirement}
			case "stale observation":
				proof.ObservedAt = auth.ObservedAt.Add(-time.Second)
			}
			proof.Revision = ""
			var err error
			proof.Revision, err = hashCanonicalJSON(proof)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.ClaimNetworkCleanup(context.Background(), auth, proof); err == nil {
				t.Fatal("invalid delete proof admitted")
			}
			name, err := networkCleanupObjectName(auth.Approval.Environment, auth.Approval.OperationID, auth.Resources[0].ResourceID, false)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := audit.Read(context.Background(), name); err == nil {
				t.Fatal("invalid proof persisted cleanup intent")
			}
		})
	}
}

func TestNetworkCleanupRechecksDeleteProofExpiryAtDispatch(t *testing.T) {
	store, _, _, auth, _ := cleanupStoreFixture(t)
	proof := cleanupPermissionFixture(t, store, auth)
	proof.ValidUntil = auth.ClaimedAt.Add(time.Second)
	proof.Revision = ""
	var err error
	proof.Revision, err = hashCanonicalJSON(proof)
	if err != nil {
		t.Fatal(err)
	}
	claim, err := store.ClaimNetworkCleanup(context.Background(), auth, proof)
	if err != nil {
		t.Fatal(err)
	}
	if err := claim.BeginDispatch(context.Background(), proof.ValidUntil); err == nil {
		t.Fatal("expired delete proof dispatched")
	}
}

func TestStagedNetworkCleanupUsesFreshEvidenceWithinOriginalApproval(t *testing.T) {
	store, _, _, auth, clock := cleanupStoreFixture(t, true)
	if !auth.ClaimedAt.After(store.plan.Binding().ValidUntil) {
		t.Fatal("fixture did not cross initial evidence expiry")
	}
	proof := cleanupPermissionFixture(t, store, auth)
	claim, err := store.ClaimNetworkCleanup(context.Background(), auth, proof)
	if err != nil {
		t.Fatal(err)
	}
	if err := claim.BeginDispatch(context.Background(), clock()); err != nil {
		t.Fatal(err)
	}
	record, err := claim.Record()
	if err != nil {
		t.Fatal(err)
	}
	if record.Authorization.Approval != store.envelope.Approval {
		t.Fatal("cleanup extended original approval")
	}
}
