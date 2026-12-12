// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

type coordinatorClock struct {
	mutex sync.Mutex
	now   time.Time
}

func (clock *coordinatorClock) Now() time.Time {
	clock.mutex.Lock()
	defer clock.mutex.Unlock()
	clock.now = clock.now.Add(time.Millisecond)
	return clock.now
}

func (clock *coordinatorClock) Advance(duration time.Duration) time.Time {
	clock.mutex.Lock()
	defer clock.mutex.Unlock()
	clock.now = clock.now.Add(duration)
	return clock.now
}

type idleOwnershipTicker struct{ ticks chan time.Time }

func (ticker *idleOwnershipTicker) Chan() <-chan time.Time { return ticker.ticks }
func (ticker *idleOwnershipTicker) Stop()                  {}

type controlMutationEvent struct {
	operation     string
	name          string
	expected      Generation
	after         Generation
	lockState     string
	acquisitionID string
}

type trackingControlStore struct {
	inner  *MemoryControlStore
	mutex  sync.Mutex
	events []controlMutationEvent
}

type lockConflictControlStore struct {
	inner       *MemoryControlStore
	lockName    ControlObjectName
	lockCAS     int
	failOnCount int
}

func (store *lockConflictControlStore) Create(ctx context.Context, name ControlObjectName, content []byte) (ObjectDescriptor, error) {
	return store.inner.Create(ctx, name, content)
}

func (store *lockConflictControlStore) Read(ctx context.Context, name ControlObjectName) (StoredObject, error) {
	return store.inner.Read(ctx, name)
}

func (store *lockConflictControlStore) CompareAndSwap(
	ctx context.Context,
	name ControlObjectName,
	expected Generation,
	content []byte,
) (ObjectDescriptor, error) {
	if name == store.lockName {
		store.lockCAS++
		if store.lockCAS == store.failOnCount {
			return ObjectDescriptor{}, ErrPreconditionFailed
		}
	}
	return store.inner.CompareAndSwap(ctx, name, expected, content)
}

func (store *trackingControlStore) Create(ctx context.Context, name ControlObjectName, content []byte) (ObjectDescriptor, error) {
	descriptor, err := store.inner.Create(ctx, name, content)
	if err == nil {
		store.record("create", name, 0, descriptor.Generation, content)
	}
	return descriptor, err
}

func (store *trackingControlStore) Read(ctx context.Context, name ControlObjectName) (StoredObject, error) {
	return store.inner.Read(ctx, name)
}

func (store *trackingControlStore) CompareAndSwap(ctx context.Context, name ControlObjectName, expected Generation, content []byte) (ObjectDescriptor, error) {
	descriptor, err := store.inner.CompareAndSwap(ctx, name, expected, content)
	if err == nil {
		store.record("cas", name, expected, descriptor.Generation, content)
	}
	return descriptor, err
}

func (store *trackingControlStore) record(operation string, name ControlObjectName, expected, after Generation, content []byte) {
	event := controlMutationEvent{operation: operation, name: name.String(), expected: expected, after: after}
	if strings.HasPrefix(name.String(), "locks/") {
		if lock, err := ParseLockRecordV2(content); err == nil {
			event.lockState, event.acquisitionID = lock.State, lock.AcquisitionID
		}
	}
	store.mutex.Lock()
	store.events = append(store.events, event)
	store.mutex.Unlock()
}

func (store *trackingControlStore) Events() []controlMutationEvent {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	return append([]controlMutationEvent(nil), store.events...)
}

type coordinatorBucketPorts struct {
	clock             func() time.Time
	auditIdentity     BucketIdentity
	controlIdentity   BucketIdentity
	auditCreated      bool
	controlCreated    bool
	controlConfigured bool
	lock              *BoundEnvironmentLockStore
	k1aError          error
}

func newCoordinatorBucketPorts(
	clock func() time.Time,
	envelope BootstrapEnvelopeV2,
	lock *BoundEnvironmentLockStore,
) *coordinatorBucketPorts {
	return &coordinatorBucketPorts{
		clock: clock,
		auditIdentity: BucketIdentity{
			Name: envelope.AuditBucket, Project: envelope.Project, Location: envelope.AuditBucketLocation,
		},
		controlIdentity: BucketIdentity{
			Name: envelope.ControlBucket, Project: envelope.Project, Location: envelope.AuditBucketLocation,
		},
		lock: lock,
	}
}

func (ports *coordinatorBucketPorts) ObserveExactAuditBucket(context.Context) (BucketObservation, error) {
	at := ports.clock()
	return BucketObservation{
		Exists: ports.auditCreated, Identity: ports.auditIdentity, Fingerprint: repeatHex("b"),
		ObservedAt: at, ValidUntil: at.Add(5 * time.Minute), Revision: repeatHex("c"),
	}, nil
}

func (ports *coordinatorBucketPorts) CreateExactAuditBucket(context.Context) (BucketDescriptor, error) {
	ports.auditCreated = true
	return BucketDescriptor{Identity: ports.auditIdentity, Generation: 1, Metageneration: 1, TimeCreated: ports.clock(), Fingerprint: repeatHex("a")}, nil
}

func (ports *coordinatorBucketPorts) ObserveExactControlBucket(context.Context) (BucketObservation, error) {
	at := ports.clock()
	return BucketObservation{
		Exists: ports.controlCreated, Identity: ports.controlIdentity, Fingerprint: repeatHex("b"),
		ObservedAt: at, ValidUntil: at.Add(5 * time.Minute), Revision: repeatHex("c"),
	}, nil
}

func (ports *coordinatorBucketPorts) ExecuteK1aAfterBucket(_ context.Context, claim VerifiedPhaseClaim, request K1aRequest) (K1aObservation, error) {
	if request.Created.Identity != ports.auditIdentity || request.Created.Generation != 1 || request.Created.Metageneration != 1 {
		return K1aObservation{}, errors.New("original audit identity not handed to configuration")
	}
	if ports.k1aError != nil {
		return K1aObservation{}, ports.k1aError
	}
	return K1aObservation{Resource: coordinatorResultResource(claim.Record.Resources[0], ResultCreated)}, nil
}

func (ports *coordinatorBucketPorts) CreateControlBucket(_ context.Context, claim VerifiedPhaseClaim) (ControlCreationObservation, error) {
	ports.controlCreated = true
	return ControlCreationObservation{Resource: coordinatorResultResource(claim.Record.Resources[0], ResultCreated), Bucket: BucketDescriptor{
		Identity: ports.controlIdentity, Generation: 1, Metageneration: 1, TimeCreated: ports.clock(), Fingerprint: repeatHex("e"),
	}}, nil
}

func (ports *coordinatorBucketPorts) ExecuteK2(_ context.Context, claim VerifiedPhaseClaim, _ K2Request) (K2Observation, error) {
	ports.controlCreated = true
	ports.controlConfigured = true
	return K2Observation{Resource: coordinatorResultResource(claim.Record.Resources[0], ResultCreated)}, nil
}

func (ports *coordinatorBucketPorts) CreateK2LLock(ctx context.Context, _ VerifiedPhaseClaim, request HeldLockCreate) (BootstrapLockHandleV2, error) {
	return ports.lock.CreateHeld(ctx, request.Record)
}

type coordinatorLifecyclePort struct {
	clock     func() time.Time
	advance   func(time.Duration) time.Time
	ticks     chan time.Time
	failStep  string
	failErr   error
	cancel    context.CancelFunc
	steps     []string
	documents []string
	finalized bool
}

func (port *coordinatorLifecyclePort) ObserveIntent(
	_ context.Context,
	_ string,
	expected []ExpectedObservationV2,
) (string, time.Time, time.Time, []ExpectedObservationV2, error) {
	at := port.clock()
	observed := append([]ExpectedObservationV2(nil), expected...)
	for index := range observed {
		observed[index].ObservationClass = ObservationAbsent
		observed[index].ObservationFingerprint = repeatHex("b")
	}
	return repeatHex("c"), at, at.Add(5 * time.Minute), observed, nil
}

func (port *coordinatorLifecyclePort) ExecuteClaimedStep(_ context.Context, claim VerifiedPhaseClaim) (ClaimedStepObservation, error) {
	port.steps = append(port.steps, claim.Record.StepID)
	if port.advance != nil && port.ticks != nil {
		port.ticks <- port.advance(BootstrapHeartbeatInterval)
		port.ticks = nil
	}
	if claim.Record.StepID == port.failStep {
		if port.cancel != nil {
			port.cancel()
		}
		return ClaimedStepObservation{}, port.failErr
	}
	resourceOutcome := ResultCreated
	switch claim.Record.StepID {
	case "k1b-audit-retention-lock", "k3-bucket-iam", "t8-isolation-gate":
		resourceOutcome = ResultDesired
	}
	resources := make([]BootstrapResultResourceV1, len(claim.Record.Resources))
	for index, resource := range claim.Record.Resources {
		resources[index] = coordinatorResultResource(resource, resourceOutcome)
	}
	return ClaimedStepObservation{Resources: resources}, nil
}

func (port *coordinatorLifecyclePort) ExecuteT8(_ context.Context, claim VerifiedPhaseClaim) (ClaimedStepObservation, isolation.T8Evidence, error) {
	outcome, err := port.ExecuteClaimedStep(context.Background(), claim)
	at := port.clock()
	return outcome, isolation.T8Evidence{Revision: repeatHex("d"), ObservedAt: at, ValidUntil: at.Add(5 * time.Minute)}, err
}

func (port *coordinatorLifecyclePort) Document(_ context.Context, _ BootstrapEnvelopeV2, lock BootstrapLockHandleV2) error {
	port.documents = append(port.documents, lock.Record.State)
	return nil
}

func (*coordinatorLifecyclePort) ProviderQuiescent(context.Context) (bool, error) { return true, nil }

func (port *coordinatorLifecyclePort) Finalize(_ context.Context, _ BootstrapEnvelopeV2, lock BootstrapLockHandleV2, release RecordRefV1) error {
	port.finalized = lock.Record.State == LockStateReleased && validRecordRef(release)
	return nil
}

func coordinatorResultResource(resource ExpectedObservationV2, outcome string) BootstrapResultResourceV1 {
	return BootstrapResultResourceV1{
		ResourceID: resource.ResourceID, ProviderID: resource.ProviderID, Outcome: outcome,
		ObservedStateFingerprint: resource.DesiredStateFingerprint,
		ProviderDescriptorSHA256: repeatHex("e"),
	}
}

func TestBootstrapCoordinatorCompletesCleanLifecycleWithOneLockAcquisition(t *testing.T) {
	t.Parallel()
	clock := &coordinatorClock{now: fixtureNow.Add(3 * time.Minute)}
	envelope := fixtureEnvelopeV2(t)
	audit := NewMemoryAuditStoreWithClock(clock.Now)
	controlStore := &trackingControlStore{inner: NewMemoryControlStoreWithClock(clock.Now)}
	lock, err := NewEnvironmentLockStore(controlStore, envelope.Environment)
	if err != nil {
		t.Fatal(err)
	}
	buckets := newCoordinatorBucketPorts(clock.Now, envelope, lock)
	ticker := &idleOwnershipTicker{ticks: make(chan time.Time)}
	lifecycle := &coordinatorLifecyclePort{clock: clock.Now, advance: clock.Advance, ticks: ticker.ticks}
	directory := fixtureStateDirectory(t)
	coordinator, err := NewBootstrapCoordinator(BootstrapCoordinatorOptions{
		PermissionProver: coordinatorPermissionProver{clock: clock.Now},
		Directory:        directory, Envelope: envelope, Holder: fixtureHolderV2(),
		AcquisitionID: strings.Repeat("2", 32), CLIVersion: "v0.0.0-test", Clock: clock.Now,
		Ticker: ticker, AuditCreator: buckets,
		ControlObserver: buckets, AuditStore: audit, ControlStore: controlStore,
		MutationPort: buckets, LifecyclePort: lifecycle,
		PendingHarnessSeed: isolation.HarnessStateSeed{Resources: isolation.HarnessResourceFingerprints{
			Network: repeatHex("1"), RoleBindings: repeatHex("2"), ServiceAccounts: repeatHex("3"),
			WipeJob: repeatHex("4"), Scheduler: repeatHex("5"), Image: repeatHex("6"),
		}},
	})
	if err != nil {
		t.Fatalf("NewBootstrapCoordinator() = %v", err)
	}
	result, err := coordinator.Run(context.Background())
	if err != nil {
		t.Fatalf("Run() = %#v, %v", result, err)
	}
	wantLifecycle := []domain.BootstrapLifecycleState{
		domain.BootstrapLifecycleLocalSealed,
		domain.BootstrapLifecycleAuditDurable,
		domain.BootstrapLifecyclePrelockOwner,
		domain.BootstrapLifecycleControlVerified,
		domain.BootstrapLifecycleNormalLockAdopted,
		domain.BootstrapLifecycleRetentionLocked,
		domain.BootstrapLifecycleFoundationLocked,
		domain.BootstrapLifecycleExecuting,
		domain.BootstrapLifecycleDrainingOrTerminal,
	}
	if !equalCanonicalValue(result.Lifecycle, wantLifecycle) {
		t.Fatalf("lifecycle = %v; want %v", result.Lifecycle, wantLifecycle)
	}
	if result.Status != string(domain.OperationComplete) || result.FinalLock.Record.State != LockStateReleased ||
		result.AcquisitionID != strings.Repeat("2", 32) || !lifecycle.finalized {
		t.Fatalf("terminal result = %#v, finalized=%v", result, lifecycle.finalized)
	}
	if !equalCanonicalValue(lifecycle.documents, []string{LockStateHeld, LockStateReleased}) {
		t.Fatalf("documented lock states = %v", lifecycle.documents)
	}
	lockObject, err := controlStore.Read(context.Background(), mustLockObjectName(t, envelope.Environment))
	if err != nil {
		t.Fatal(err)
	}
	parsedLock, err := ParseLockRecordV2(lockObject.Content)
	if err != nil || parsedLock.State != LockStateReleased {
		t.Fatalf("final lock = %#v, %v", parsedLock, err)
	}
	harnessObject, err := controlStore.Read(context.Background(), HarnessStateObjectName())
	if err != nil {
		t.Fatal(err)
	}
	harness, err := isolation.ParseHarnessStateV1(harnessObject.Content)
	wantFingerprints, fingerprintErr := bootstrap.HarnessFingerprints(coordinator.plan)
	if err != nil || fingerprintErr != nil || harness.Resources() != wantFingerprints ||
		harness.Resources().Network == repeatHex("1") {
		t.Fatalf("pending harness did not derive sealed-plan fingerprints: got=%#v want=%#v parse=%v fingerprint=%v", harness.Resources(), wantFingerprints, err, fingerprintErr)
	}
	assertLockMutationHistory(t, controlStore.Events(), mustLockObjectName(t, envelope.Environment).String(), result.AcquisitionID)
	for _, name := range SeedObjectNames(envelope.Environment) {
		if name == mustLockObjectName(t, envelope.Environment).String() {
			t.Fatal("K4 seed registry contains lock")
		}
	}
	assertProtocolObjects(t, audit, envelope)
	localEnvelope := filepath.Join(directory.Path(), envelopeFilePrefix+envelope.OperationID+".json")
	if err := os.Remove(localEnvelope); err != nil {
		t.Fatalf("remove local S0 cache: %v", err)
	}
	reconstructed, err := ReconstructCleanBootstrapV2(context.Background(), audit, controlStore, envelope)
	if err != nil || !equalCanonicalValue(reconstructed.Lifecycle, result.Lifecycle) ||
		len(reconstructed.Claims) != 17 || len(reconstructed.Results) != 17 {
		t.Fatalf("ReconstructCleanBootstrapV2() = %#v, %v", reconstructed, err)
	}
}

func assertLockMutationHistory(t *testing.T, events []controlMutationEvent, lockName, acquisitionID string) {
	t.Helper()
	creates, heldUpdates, releases := 0, 0, 0
	lastGeneration := Generation(0)
	for _, event := range events {
		if event.name != lockName {
			continue
		}
		if event.operation == "create" {
			creates++
		}
		if event.expected != 0 && event.expected != lastGeneration {
			t.Fatalf("lock CAS expected generation %d after %d", event.expected, lastGeneration)
		}
		if event.after <= lastGeneration {
			t.Fatalf("lock generation did not advance: %d after %d", event.after, lastGeneration)
		}
		lastGeneration = event.after
		if event.lockState == LockStateReleased {
			releases++
		} else if event.lockState != LockStateHeld || event.acquisitionID != acquisitionID {
			t.Fatalf("held lock lineage changed: %#v", event)
		} else if event.operation == "cas" {
			heldUpdates++
		}
	}
	// Adoption, the two K3 permission-continuity renewals, and K5 continuity
	// require four held CAS writes. The injected timer may share a renewal with
	// an explicit request: OwnershipManager deliberately coalesces recent ticks.
	// Timer scheduling/expiry is checked in ownership_expiry_test.go; it must not
	// make this lifecycle/lineage assertion depend on actor scheduling order.
	if creates != 1 || heldUpdates < 4 || releases != 1 {
		t.Fatalf("lock creates=%d held updates=%d releases=%d; want 1/>=4/1", creates, heldUpdates, releases)
	}
}

func TestBootstrapCoordinatorRecordsUnknownResultAfterAmbiguousClaimedCall(t *testing.T) {
	t.Parallel()
	clock := &coordinatorClock{now: fixtureNow.Add(3 * time.Minute)}
	envelope := fixtureEnvelopeV2(t)
	audit := NewMemoryAuditStoreWithClock(clock.Now)
	controlStore := NewMemoryControlStoreWithClock(clock.Now)
	lock, _ := NewEnvironmentLockStore(controlStore, envelope.Environment)
	buckets := newCoordinatorBucketPorts(clock.Now, envelope, lock)
	buckets.k1aError = context.DeadlineExceeded
	coordinator, err := NewBootstrapCoordinator(BootstrapCoordinatorOptions{
		PermissionProver: coordinatorPermissionProver{clock: clock.Now},
		Directory:        fixtureStateDirectory(t), Envelope: envelope, Holder: fixtureHolderV2(),
		AcquisitionID: strings.Repeat("2", 32), CLIVersion: "v0.0.0-test", Clock: clock.Now,
		Ticker: &idleOwnershipTicker{ticks: make(chan time.Time)}, AuditCreator: buckets,
		ControlObserver: buckets, AuditStore: audit, ControlStore: controlStore,
		MutationPort: buckets, LifecyclePort: &coordinatorLifecyclePort{clock: clock.Now},
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := coordinator.Run(context.Background())
	if !errors.Is(err, ErrBootstrapRecoveryRequired) || result.Status != "RECOVERY_REQUIRED" {
		t.Fatalf("Run() status=%q error=%v", result.Status, err)
	}
	name, _ := BootstrapResultObjectName(envelope.Environment, envelope.OperationID, "k1a-audit-handoff", 1)
	object, err := audit.Read(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	record, err := ParseBootstrapPhaseResultV1(object.Content)
	if err != nil || record.Outcome != ResultUnknown || record.ErrorClass != ResultErrorUnknown ||
		record.NextLifecycleState != ResultRecoveryRequired || !record.CallIssued {
		t.Fatalf("failure result = %#v, %v", record, err)
	}
}

func TestBootstrapCoordinatorReportsLockLostAfterRenewalConflict(t *testing.T) {
	t.Parallel()
	clock := &coordinatorClock{now: fixtureNow.Add(3 * time.Minute)}
	envelope := fixtureEnvelopeV2(t)
	audit := NewMemoryAuditStoreWithClock(clock.Now)
	lockName := mustLockObjectName(t, envelope.Environment)
	controlStore := &lockConflictControlStore{
		inner: NewMemoryControlStoreWithClock(clock.Now), lockName: lockName, failOnCount: 2,
	}
	lock, err := NewEnvironmentLockStore(controlStore, envelope.Environment)
	if err != nil {
		t.Fatal(err)
	}
	buckets := newCoordinatorBucketPorts(clock.Now, envelope, lock)
	coordinator, err := NewBootstrapCoordinator(BootstrapCoordinatorOptions{
		PermissionProver: coordinatorPermissionProver{clock: clock.Now},
		Directory:        fixtureStateDirectory(t), Envelope: envelope, Holder: fixtureHolderV2(),
		AcquisitionID: strings.Repeat("2", 32), CLIVersion: "v0.0.0-test", Clock: clock.Now,
		Ticker: &idleOwnershipTicker{ticks: make(chan time.Time)}, AuditCreator: buckets,
		ControlObserver: buckets, AuditStore: audit, ControlStore: controlStore,
		MutationPort: buckets, LifecyclePort: &coordinatorLifecyclePort{clock: clock.Now},
		PendingHarnessSeed: isolation.HarnessStateSeed{Resources: isolation.HarnessResourceFingerprints{
			Network: repeatHex("1"), RoleBindings: repeatHex("2"), ServiceAccounts: repeatHex("3"),
			WipeJob: repeatHex("4"), Scheduler: repeatHex("5"), Image: repeatHex("6"),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := coordinator.Run(context.Background())
	if !errors.Is(err, ErrBootstrapLockLost) || result.Status != bootstrapStatusLockLost {
		t.Fatalf("Run() status=%q error=%v", result.Status, err)
	}
	if stopErr := result.Ownership.Stop(context.Background()); stopErr != nil {
		t.Fatalf("stop ownership manager: %v", stopErr)
	}
	object, readErr := controlStore.Read(context.Background(), lockName)
	if readErr != nil {
		t.Fatal(readErr)
	}
	lockRecord, parseErr := ParseLockRecordV2(object.Content)
	if parseErr != nil || lockRecord.State != LockStateHeld {
		t.Fatalf("lock after loss = %#v, %v", lockRecord, parseErr)
	}
}

func TestBootstrapCoordinatorKeepsOwnershipAndRecordsUnknownAfterCancellation(t *testing.T) {
	t.Parallel()
	clock := &coordinatorClock{now: fixtureNow.Add(3 * time.Minute)}
	envelope := fixtureEnvelopeV2(t)
	audit := NewMemoryAuditStoreWithClock(clock.Now)
	controlStore := NewMemoryControlStoreWithClock(clock.Now)
	lock, err := NewEnvironmentLockStore(controlStore, envelope.Environment)
	if err != nil {
		t.Fatal(err)
	}
	buckets := newCoordinatorBucketPorts(clock.Now, envelope, lock)
	runContext, cancel := context.WithCancel(context.Background())
	lifecycle := &coordinatorLifecyclePort{
		clock: clock.Now, failStep: "k1b-audit-retention-lock", failErr: context.Canceled, cancel: cancel,
	}
	coordinator, err := NewBootstrapCoordinator(BootstrapCoordinatorOptions{
		PermissionProver: coordinatorPermissionProver{clock: clock.Now},
		Directory:        fixtureStateDirectory(t), Envelope: envelope, Holder: fixtureHolderV2(),
		AcquisitionID: strings.Repeat("2", 32), CLIVersion: "v0.0.0-test", Clock: clock.Now,
		Ticker: &idleOwnershipTicker{ticks: make(chan time.Time)}, AuditCreator: buckets,
		ControlObserver: buckets, AuditStore: audit, ControlStore: controlStore,
		MutationPort: buckets, LifecyclePort: lifecycle,
		PendingHarnessSeed: isolation.HarnessStateSeed{Resources: isolation.HarnessResourceFingerprints{
			Network: repeatHex("1"), RoleBindings: repeatHex("2"), ServiceAccounts: repeatHex("3"),
			WipeJob: repeatHex("4"), Scheduler: repeatHex("5"), Image: repeatHex("6"),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := coordinator.Run(runContext)
	if !errors.Is(err, ErrBootstrapRecoveryRequired) || result.Ownership == nil {
		t.Fatalf("Run() = %#v, %v", result, err)
	}
	resultName, _ := BootstrapResultObjectName(
		envelope.Environment,
		envelope.OperationID,
		"k1b-audit-retention-lock",
		1,
	)
	object, readErr := audit.Read(context.Background(), resultName)
	resultRecord, parseErr := ParseBootstrapPhaseResultV1(object.Content)
	if readErr != nil || parseErr != nil || resultRecord.Outcome != ResultUnknown || !resultRecord.CallIssued {
		t.Fatalf("cancellation result = %#v, read=%v parse=%v", resultRecord, readErr, parseErr)
	}
	handle, _, mode, snapshotErr := result.Ownership.Snapshot(context.Background())
	if snapshotErr != nil || mode != string(ownershipLockV2) || handle.Record.State != LockStateHeld {
		t.Fatalf("ownership after cancellation = mode %q lock %q error %v", mode, handle.Record.State, snapshotErr)
	}
	if stopErr := result.Ownership.Stop(context.Background()); stopErr != nil {
		t.Fatalf("stop ownership manager: %v", stopErr)
	}
}

func assertProtocolObjects(t *testing.T, audit *MemoryAuditStore, envelope BootstrapEnvelopeV2) {
	t.Helper()
	ctx := context.Background()
	claimsPrefix, _ := BootstrapClaimsPrefix(envelope.Environment, envelope.OperationID)
	claims, err := audit.List(ctx, claimsPrefix)
	if err != nil || len(claims) != 17 {
		t.Fatalf("claims = %d, %v; want 17", len(claims), err)
	}
	for _, name := range claims {
		object, readErr := audit.Read(ctx, name)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if _, parseErr := ParseBootstrapPhaseClaimV1(object.Content); parseErr != nil {
			t.Fatalf("parse claim %s: %v", name, parseErr)
		}
	}
	resultsPrefix, _ := BootstrapResultsPrefix(envelope.Environment, envelope.OperationID)
	results, err := audit.List(ctx, resultsPrefix)
	if err != nil || len(results) != 17 {
		t.Fatalf("results = %d, %v; want 17", len(results), err)
	}
	for _, name := range results {
		object, readErr := audit.Read(ctx, name)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if _, parseErr := ParseBootstrapPhaseResultV1(object.Content); parseErr != nil {
			t.Fatalf("parse result %s: %v", name, parseErr)
		}
	}
	ownersPrefix, _ := BootstrapOwnersPrefix(envelope.Environment, envelope.OperationID)
	owners, err := audit.List(ctx, ownersPrefix)
	if err != nil || len(owners) != 1 {
		t.Fatalf("owners = %d, %v; want 1", len(owners), err)
	}
	heartbeatsPrefix, _ := BootstrapHeartbeatsPrefix(envelope.Environment, envelope.OperationID, 1)
	heartbeats, err := audit.List(ctx, heartbeatsPrefix)
	if err != nil || len(heartbeats) == 0 {
		t.Fatalf("heartbeats = %d, %v; want at least 1", len(heartbeats), err)
	}
	stepsPrefix, _ := BootstrapStepsPrefix(envelope.Environment, envelope.OperationID)
	steps, err := audit.List(ctx, stepsPrefix)
	if err != nil || len(steps) != 9 {
		t.Fatalf("journal entries = %d, %v; want 9", len(steps), err)
	}
}

func mustLockObjectName(t *testing.T, environment string) ControlObjectName {
	t.Helper()
	name, err := LockObjectName(environment)
	if err != nil {
		t.Fatal(err)
	}
	return name
}
