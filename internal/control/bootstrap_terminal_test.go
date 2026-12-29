// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
)

type terminalHookLifecycle struct {
	coordinatorLifecyclePort
	documentHook    func(BootstrapLockHandleV2) error
	observeHook     func(context.Context, string) error
	quiescenceHook  func(int) (bool, error)
	quiescenceCalls int
}

func (port *terminalHookLifecycle) ObserveIntent(ctx context.Context, step string, expected []ExpectedObservationV2) (string, time.Time, time.Time, []ExpectedObservationV2, error) {
	if port.observeHook != nil {
		if err := port.observeHook(ctx, step); err != nil {
			return "", time.Time{}, time.Time{}, nil, err
		}
	}
	return port.coordinatorLifecyclePort.ObserveIntent(ctx, step, expected)
}

func (port *terminalHookLifecycle) Document(ctx context.Context, envelope BootstrapEnvelopeV2, lock BootstrapLockHandleV2) error {
	if port.documentHook != nil {
		if err := port.documentHook(lock); err != nil {
			return err
		}
	}
	return port.coordinatorLifecyclePort.Document(ctx, envelope, lock)
}

func (port *terminalHookLifecycle) ProviderQuiescent(context.Context) (bool, error) {
	port.quiescenceCalls++
	if port.quiescenceHook != nil {
		return port.quiescenceHook(port.quiescenceCalls)
	}
	return true, nil
}

func terminalCoordinatorFixture(t *testing.T, staged ...bool) (*BootstrapCoordinator, *MemoryAuditStore, *MemoryControlStore, *terminalHookLifecycle) {
	t.Helper()
	clock := &coordinatorClock{now: fixtureNow.Add(3 * time.Minute)}
	envelope := fixtureEnvelopeV2(t)
	if len(staged) > 0 && staged[0] {
		plan := fixturePermissionPlan(t, true)
		var err error
		envelope, err = PrepareBootstrapEnvelopeV2(plan, fixtureOperationID, fixtureAccount, fixtureProject, plan.DocumentHash(), fixtureNow.Add(2*time.Minute))
		if err != nil {
			t.Fatal(err)
		}
	}
	audit := NewMemoryAuditStoreWithClock(clock.Now)
	state := NewMemoryControlStoreWithClock(clock.Now)
	lock, err := NewEnvironmentLockStore(state, envelope.Environment)
	if err != nil {
		t.Fatal(err)
	}
	buckets := newCoordinatorBucketPorts(clock.Now, envelope, lock)
	lifecycle := &terminalHookLifecycle{coordinatorLifecyclePort: coordinatorLifecyclePort{clock: clock.Now, advance: clock.Advance}}
	coordinator, err := NewBootstrapCoordinator(BootstrapCoordinatorOptions{
		PermissionProver: coordinatorPermissionProver{clock: clock.Now},
		Directory:        fixtureStateDirectory(t), Envelope: envelope, Holder: fixtureHolderV2(),
		AcquisitionID: strings.Repeat("2", 32), CLIVersion: "v0.0.0-test", Clock: clock.Now,
		Ticker: &idleOwnershipTicker{ticks: make(chan time.Time)}, AuditCreator: buckets,
		ControlObserver: buckets, AuditStore: audit, ControlStore: state,
		MutationPort: buckets, LifecyclePort: lifecycle,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if coordinator.manager != nil {
			select {
			case <-coordinator.manager.done:
				return
			default:
			}
			if err := coordinator.manager.Stop(context.Background()); err != nil {
				t.Errorf("stop ownership: %v", err)
			}
		}
	})
	return coordinator, audit, state, lifecycle
}

// Simulate a corrupt/untrusted store while retaining a valid descriptor and
// canonical self-hash. Production AuditStore intentionally has no overwrite.
func replaceTerminalAuditBytes(t *testing.T, audit *MemoryAuditStore, name AuditObjectName, content []byte) ObjectDescriptor {
	t.Helper()
	audit.objects.mutex.Lock()
	defer audit.objects.mutex.Unlock()
	old, exists := audit.objects.objects[name.String()]
	if !exists {
		t.Fatal("missing fixture audit object")
	}
	descriptor := DescribeContent(content)
	descriptor.Generation = old.descriptor.Generation
	descriptor.TimeCreated = old.descriptor.TimeCreated
	audit.objects.objects[name.String()] = memoryObject{descriptor: descriptor, content: append([]byte(nil), content...)}
	return descriptor
}

func rewriteTerminalClaimAndResult(t *testing.T, audit *MemoryAuditStore, envelope BootstrapEnvelopeV2,
	mutate func(*BootstrapPhaseClaimV1),
) {
	t.Helper()
	claimName, _ := BootstrapClaimObjectName(envelope.Environment, envelope.OperationID, "t1-network", 1)
	resultName, _ := BootstrapResultObjectName(envelope.Environment, envelope.OperationID, "t1-network", 1)
	claimObject, err := audit.Read(context.Background(), claimName)
	if err != nil {
		t.Fatal(err)
	}
	claim, err := ParseBootstrapPhaseClaimV1(claimObject.Content)
	if err != nil {
		t.Fatal(err)
	}
	mutate(&claim)
	// Keep the forged permission record internally consistent too, so this
	// exercises sealed-plan admission instead of only the structural decoder.
	if claim.PermissionEvidence != nil {
		for i := range claim.PermissionEvidence.Grants {
			claim.PermissionEvidence.Grants[i].Identity = claim.ExecutingIdentity
		}
		claim.PermissionEvidence.Revision = ""
		claim.PermissionEvidence.Revision, err = hashCanonicalJSON(*claim.PermissionEvidence)
		if err != nil {
			t.Fatal(err)
		}
	}
	claim.RecordSHA256 = ""
	claim, encoded, err := SealBootstrapPhaseClaimV1(claim)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := replaceTerminalAuditBytes(t, audit, claimName, encoded)
	resultObject, err := audit.Read(context.Background(), resultName)
	if err != nil {
		t.Fatal(err)
	}
	result, err := ParseBootstrapPhaseResultV1(resultObject.Content)
	if err != nil {
		t.Fatal(err)
	}
	result.Claim = ProviderDescriptor(descriptor)
	result.ClaimSHA256 = claim.RecordSHA256
	result.EnvelopeSHA256 = claim.EnvelopeSHA256
	for index := range result.Resources {
		result.Resources[index].ProviderID = claim.Resources[index].ProviderID
		result.Resources[index].ObservedStateFingerprint = claim.Resources[index].DesiredStateFingerprint
	}
	result.RecordSHA256 = ""
	result, encoded, err = SealBootstrapPhaseResultV1(result)
	if err != nil {
		t.Fatal(err)
	}
	ref := RecordRefV1{Name: claimName.String(), Descriptor: ProviderDescriptor(descriptor), RecordSHA256: claim.RecordSHA256}
	if err := ValidateClaimResultBinding(claim, ref, result); err != nil {
		t.Fatalf("tampered pair must remain internally consistent: %v", err)
	}
	replaceTerminalAuditBytes(t, audit, resultName, encoded)
}

func TestBootstrapTerminalRejectsConsistentlyRehashedUnapprovedClaims(t *testing.T) {
	t.Parallel()
	cases := map[string]func(*BootstrapPhaseClaimV1){
		"identity":          func(claim *BootstrapPhaseClaimV1) { claim.ExecutingIdentity = domain.IdentityVM },
		"envelope":          func(claim *BootstrapPhaseClaimV1) { claim.EnvelopeSHA256 = repeatHex("f") },
		"approval path":     func(claim *BootstrapPhaseClaimV1) { claim.ApprovalRef += ".foreign" },
		"lock path":         func(claim *BootstrapPhaseClaimV1) { claim.Authority.LockRef = "locks/foreign.json" },
		"pre-adoption lock": func(claim *BootstrapPhaseClaimV1) { claim.Authority.Lock.Generation = 1 },
		"resource name":     func(claim *BootstrapPhaseClaimV1) { claim.Resources[0].Name += "-foreign" },
		"provider identity": func(claim *BootstrapPhaseClaimV1) { claim.Resources[0].ProviderID += "-foreign" },
		"desired state":     func(claim *BootstrapPhaseClaimV1) { claim.Resources[0].DesiredStateFingerprint = repeatHex("f") },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			coordinator, audit, state, lifecycle := terminalCoordinatorFixture(t)
			lifecycle.documentHook = func(lock BootstrapLockHandleV2) error {
				if lock.Record.State == LockStateHeld {
					rewriteTerminalClaimAndResult(t, audit, coordinator.options.Envelope, mutate)
				}
				return nil
			}
			result, err := coordinator.Run(context.Background())
			if !errors.Is(err, ErrBootstrapRecoveryRequired) || result.Status == string(domain.OperationComplete) || lifecycle.finalized {
				t.Fatalf("unsafe terminal result: status=%s finalized=%v err=%v", result.Status, lifecycle.finalized, err)
			}
			lock, err := coordinator.lock.ReadExact(context.Background())
			if err != nil || lock.Record.State != LockStateHeld {
				t.Fatalf("rejection released lock: %s, %v", lock.Record.State, err)
			}
			releaseName, _ := BootstrapClaimObjectName(coordinator.options.Envelope.Environment, coordinator.options.Envelope.OperationID, "terminal-lock-release", 1)
			if _, err := audit.Read(context.Background(), releaseName); !errors.Is(err, ErrObjectNotFound) {
				t.Fatalf("release claim exists after refusal: %v", err)
			}
			if _, err := ReconstructCleanBootstrapV2(context.Background(), audit, state, coordinator.options.Envelope); err == nil {
				t.Fatal("incomplete operation reconstructed as clean")
			}
		})
	}
}

func TestBootstrapTerminalQuiescenceAndDocumentationFailures(t *testing.T) {
	t.Parallel()
	for _, stage := range []string{"held docs", "released docs", "held active", "released active", "held unknown", "released unknown", "released evidence"} {
		t.Run(stage, func(t *testing.T) {
			t.Parallel()
			coordinator, audit, _, lifecycle := terminalCoordinatorFixture(t)
			afterRelease := strings.HasPrefix(stage, "released")
			lifecycle.documentHook = func(lock BootstrapLockHandleV2) error {
				if (lock.Record.State == LockStateReleased) != afterRelease {
					return nil
				}
				if strings.HasSuffix(stage, "docs") {
					return errors.New("documentation unavailable")
				}
				if stage == "released evidence" {
					rewriteTerminalClaimAndResult(t, audit, coordinator.options.Envelope, func(claim *BootstrapPhaseClaimV1) {
						claim.ExecutingIdentity = domain.IdentityVM
					})
				}
				return nil
			}
			lifecycle.quiescenceHook = func(call int) (bool, error) {
				if (call == 2) != afterRelease {
					return true, nil
				}
				if strings.HasSuffix(stage, "active") {
					return false, nil
				}
				if strings.HasSuffix(stage, "unknown") {
					return false, context.DeadlineExceeded
				}
				return true, nil
			}
			result, err := coordinator.Run(context.Background())
			wantErr, wantLock := ErrBootstrapRecoveryRequired, LockStateHeld
			if afterRelease {
				wantErr, wantLock = ErrBootstrapReleasePending, LockStateReleased
			}
			if !errors.Is(err, wantErr) || result.Status == string(domain.OperationComplete) || lifecycle.finalized {
				t.Fatalf("status=%s finalized=%v error=%v; want %v", result.Status, lifecycle.finalized, err, wantErr)
			}
			lock, readErr := coordinator.lock.ReadExact(context.Background())
			if readErr != nil || lock.Record.State != wantLock {
				t.Fatalf("lock=%s error=%v; want %s", lock.Record.State, readErr, wantLock)
			}
		})
	}
}

func TestBootstrapTerminalReconstructionPinsReleasedEvidence(t *testing.T) {
	t.Parallel()
	coordinator, audit, state, _ := terminalCoordinatorFixture(t)
	result, err := coordinator.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	reconstructed, err := ReconstructCleanBootstrapV2(context.Background(), audit, state, coordinator.options.Envelope)
	if err != nil || !equalCanonicalValue(reconstructed.FinalLock, result.FinalLock) || reconstructed.ReleaseResult != result.ReleaseResult {
		t.Fatalf("terminal evidence differs: %v", err)
	}
	// A byte-identical but newly generated release is not the recorded release.
	name, _ := LockObjectName(coordinator.options.Envelope.Environment)
	if _, err := state.CompareAndSwap(context.Background(), name, Generation(result.FinalLock.Descriptor.Generation), result.FinalLock.Bytes); err != nil {
		t.Fatal(err)
	}
	if _, err := ReconstructCleanBootstrapV2(context.Background(), audit, state, coordinator.options.Envelope); err == nil {
		t.Fatal("accepted a replacement released-lock generation")
	}
}

func TestBootstrapTerminalRejectsRehashedLineageAndRenamedJournal(t *testing.T) {
	coordinator, original, state, _ := terminalCoordinatorFixture(t)
	if _, err := coordinator.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	envelope := coordinator.options.Envelope
	ownerName, _ := BootstrapOwnerObjectName(envelope.Environment, envelope.OperationID, 1)
	heartbeatName, _ := BootstrapHeartbeatObjectName(envelope.Environment, envelope.OperationID, 1, 1)
	adoptionName, _ := BootstrapLockAdoptedObjectName(envelope.Environment, envelope.OperationID)
	cases := []struct {
		name   string
		object AuditObjectName
		field  string
		value  any
		want   string
	}{
		{"owner binding", ownerName, "envelopeBindingSha256", repeatHex("f"), "owner lineage"},
		{"owner plan hash", ownerName, "planV1Hash", repeatHex("f"), "owner lineage"},
		{"owner environment", ownerName, "environment", "foreign", "owner lineage"},
		{"heartbeat binding", heartbeatName, "envelopeBindingSha256", repeatHex("f"), "heartbeat lineage"},
		{"heartbeat operation", heartbeatName, "operationId", "op-1111111111111111", "heartbeat lineage"},
		{"heartbeat epoch", heartbeatName, "epoch", 2, "heartbeat lineage"},
		{"adoption binding", adoptionName, "envelopeBindingSha256", repeatHex("f"), "adoption"},
		{"adoption lock path", adoptionName, "lockRef", "locks/foreign.json", "adoption"},
		{"adoption contract", adoptionName, "contractHash", repeatHex("f"), "adoption"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			audit := cloneTerminalAuditStore(original)
			object, err := audit.Read(context.Background(), test.object)
			if err != nil {
				t.Fatal(err)
			}
			var document map[string]any
			if err := json.Unmarshal(object.Content, &document); err != nil {
				t.Fatal(err)
			}
			document[test.field] = test.value
			document["recordSha256"] = ""
			encoded, err := json.Marshal(document)
			if err != nil {
				t.Fatal(err)
			}
			switch test.object {
			case ownerName:
				var record BootstrapOwnerV1
				err = json.Unmarshal(encoded, &record)
				if err == nil {
					_, encoded, err = SealBootstrapOwnerV1(record)
				}
			case heartbeatName:
				var record BootstrapHeartbeatV1
				err = json.Unmarshal(encoded, &record)
				if err == nil {
					_, encoded, err = SealBootstrapHeartbeatV1(record)
				}
			case adoptionName:
				var record BootstrapLockAdoptedV1
				err = json.Unmarshal(encoded, &record)
				if err == nil {
					_, encoded, err = SealBootstrapLockAdoptedV1(record)
				}
			}
			if err != nil {
				t.Fatalf("tampered record must remain schema-valid: %v", err)
			}
			replaceTerminalAuditBytes(t, audit, test.object, encoded)
			if _, err := ReconstructCleanBootstrapV2(context.Background(), audit, state, envelope); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("reconstruction error=%v; want direct %s rejection", err, test.want)
			}
		})
	}
	t.Run("renamed journal", func(t *testing.T) {
		audit := cloneTerminalAuditStore(original)
		prefix, _ := BootstrapStepsPrefix(envelope.Environment, envelope.OperationID)
		names, err := audit.List(context.Background(), prefix)
		if err != nil || len(names) != 9 {
			t.Fatalf("journal names=%d err=%v", len(names), err)
		}
		audit.objects.objects[names[1].String()+".foreign"] = audit.objects.objects[names[1].String()]
		delete(audit.objects.objects, names[1].String())
		if _, err := ReconstructCleanBootstrapV2(context.Background(), audit, state, envelope); err == nil || !strings.Contains(err.Error(), "lifecycle entry") {
			t.Fatalf("renamed journal error=%v", err)
		}
	})
}

func cloneTerminalAuditStore(original *MemoryAuditStore) *MemoryAuditStore {
	clone := NewMemoryAuditStore()
	original.objects.mutex.Lock()
	defer original.objects.mutex.Unlock()
	for name, object := range original.objects.objects {
		clone.objects.objects[name] = memoryObject{descriptor: object.descriptor, content: append([]byte(nil), object.content...)}
	}
	return clone
}

func TestStagedCoordinatorRenewsEvidenceUnderOneApprovalAndLock(t *testing.T) {
	coordinator, audit, _, lifecycle := terminalCoordinatorFixture(t, true)
	var renewed bool
	lifecycle.observeHook = func(ctx context.Context, step string) error {
		if step != "k1b-audit-retention-lock" {
			return nil
		}
		lifecycle.advance(2 * time.Minute)
		if !coordinator.options.Clock().After(coordinator.plan.Binding().ValidUntil) {
			t.Fatal("fixture did not cross initial expiry")
		}
		handle, err := coordinator.manager.RenewNow(ctx)
		renewed = err == nil && handle.Record.AcquisitionID == coordinator.options.AcquisitionID
		return err
	}
	result, err := coordinator.Run(context.Background())
	if err != nil || result.Status != string(domain.OperationComplete) || !renewed {
		t.Fatalf("staged run: status=%s renewed=%v err=%v", result.Status, renewed, err)
	}
	if result.FinalLock.Record.State != LockStateReleased {
		t.Fatal("final lock not released")
	}
	name, _ := BootstrapClaimObjectName(coordinator.options.Envelope.Environment, coordinator.options.Envelope.OperationID, "k1b-audit-retention-lock", 1)
	object, err := audit.Read(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	claim, err := ParseBootstrapPhaseClaimV1(object.Content)
	if err != nil || claim.PermissionEvidence == nil || !claim.ClaimedAt.After(coordinator.plan.Binding().ValidUntil) {
		t.Fatalf("renewed claim missing: %v", err)
	}
	if claim.Approval != coordinator.options.Envelope.Approval || claim.Authority.AcquisitionID != coordinator.options.AcquisitionID {
		t.Fatal("renewal changed approval or acquisition")
	}
}

func TestStagedCoordinatorRejectsMissingCreationPortBeforeRun(t *testing.T) {
	coordinator, _, _, _ := terminalCoordinatorFixture(t, true)
	options := coordinator.options
	// Embed only the legacy interface to deliberately hide the creation method.
	options.MutationPort = struct{ BootstrapMutationPort }{options.MutationPort}
	if _, err := NewBootstrapCoordinator(options); err == nil {
		t.Fatal("staged coordinator accepted a port that cannot create safely")
	}
}
