// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

func networkEvidenceFixture(at time.Time) *BootstrapNetworkCreationV1 {
	return &BootstrapNetworkCreationV1{IncarnationID: "1001", OperationID: "2001", OperationName: "operation-example",
		CreationTime: at, InsertTime: at, EndTime: at,
		Routes: []BootstrapNetworkRouteV1{{IncarnationID: "3001", Name: "default-route-example",
			ProviderID: "projects/example-project/global/routes/default-route-example", CreationTime: at}}}
}

func TestNetworkCreationRecordRoundTripAndTampering(t *testing.T) {
	base, err := ParseBootstrapPhaseResultV1(fixtureProtocolDocuments(t)["result"].encoded)
	if err != nil {
		t.Fatal(err)
	}
	base.Resources[0].ProviderID = "projects/example-project/global/networks/example-network"
	base.Resources[0].NetworkCreation = networkEvidenceFixture(base.RecordedAt)
	_, data, err := SealBootstrapPhaseResultV1(base)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := ParseBootstrapPhaseResultV1(data)
	if err != nil || decoded.Resources[0].NetworkCreation.IncarnationID != "1001" {
		t.Fatalf("round trip: %v", err)
	}
	for _, hostile := range [][]byte{
		bytes.Replace(data, []byte(`"incarnationId":"1001"`), []byte(`"incarnationId":"9999"`), 1),
		bytes.Replace(data, []byte(`"incarnationId":"1001"`), []byte(`"incarnationId":"1001","incarnationId":"9999"`), 1),
		bytes.Replace(data, []byte(`"networkCreation":{`), []byte(`"networkCreation":{"unknown":true,`), 1),
	} {
		if _, err := ParseBootstrapPhaseResultV1(hostile); !errors.Is(err, ErrInvalidBootstrapRecord) {
			t.Fatalf("accepted corrupt creation evidence: %v", err)
		}
	}
	for name, mutate := range map[string]func(*BootstrapResultResourceV1){
		"foreign network": func(r *BootstrapResultResourceV1) {
			r.ProviderID = "projects/foreign-project/global/networks/example-network"
		},
		"foreign route": func(r *BootstrapResultResourceV1) {
			r.NetworkCreation.Routes[0].ProviderID = "projects/foreign-project/global/routes/default-route-example"
		},
		"missing operation": func(r *BootstrapResultResourceV1) { r.NetworkCreation.OperationID = "" },
		"overflow":          func(r *BootstrapResultResourceV1) { r.NetworkCreation.IncarnationID = "18446744073709551616" },
		"noncanonical id":   func(r *BootstrapResultResourceV1) { r.NetworkCreation.IncarnationID = "01001" },
		"future completion": func(r *BootstrapResultResourceV1) { r.NetworkCreation.EndTime = base.RecordedAt.Add(time.Second) },
		"missing routes":    func(r *BootstrapResultResourceV1) { r.NetworkCreation.Routes = nil },
		"unowned existing":  func(r *BootstrapResultResourceV1) { r.Outcome = ResultDesired },
	} {
		t.Run(name, func(t *testing.T) {
			value, err := ParseBootstrapPhaseResultV1(data)
			if err != nil {
				t.Fatal(err)
			}
			mutate(&value.Resources[0])
			if _, _, err := SealBootstrapPhaseResultV1(value); !errors.Is(err, ErrInvalidBootstrapRecord) {
				t.Fatalf("accepted invalid evidence: %v", err)
			}
		})
	}
	base.Resources[0].Outcome = ResultUnknown
	base.Resources[0].NetworkCreation.Routes = nil
	base.Outcome, base.ErrorClass, base.NextLifecycleState = ResultUnknown, ResultErrorUnknown, ResultRecoveryRequired
	_, partial, err := SealBootstrapPhaseResultV1(base)
	if err != nil {
		t.Fatalf("lost partial parent evidence: %v", err)
	}
	if _, err := ParseBootstrapPhaseResultV1(partial); err != nil {
		t.Fatalf("partial evidence cannot be read: %v", err)
	}
}

type capturedFailureWriter struct{ result BootstrapPhaseResultV1 }

func (writer *capturedFailureWriter) CreateAndVerifyResult(_ context.Context, result BootstrapPhaseResultV1) (RecordRefV1, error) {
	writer.result = result
	return RecordRefV1{}, nil
}

func TestFailureResultPreservesCreationWithoutSuccess(t *testing.T) {
	at := fixtureNow
	coordinator := &BootstrapCoordinator{options: BootstrapCoordinatorOptions{Clock: func() time.Time { return at }}}
	expected := ExpectedObservationV2{ResourceID: "test-network", ProviderID: "projects/example-project/global/networks/example-network", DesiredStateFingerprint: repeatHex("a")}
	claim := VerifiedPhaseClaim{Record: BootstrapPhaseClaimV1{Resources: []ExpectedObservationV2{expected}}}
	supplied := []BootstrapResultResourceV1{{ResourceID: expected.ResourceID, ProviderID: expected.ProviderID,
		ObservedStateFingerprint: expected.DesiredStateFingerprint, Outcome: ResultCreated, NetworkCreation: networkEvidenceFixture(at)}}
	writer := &capturedFailureWriter{}
	cause := errors.New("post-create verification failed")
	if err := coordinator.failClaimWithEvidence(context.Background(), writer, claim, cause, supplied); !errors.Is(err, cause) {
		t.Fatal(err)
	}
	result := writer.result
	if result.Outcome != ResultUnknown || result.NextLifecycleState != ResultRecoveryRequired || result.Resources[0].Outcome != ResultUnknown ||
		result.Resources[0].NetworkCreation.IncarnationID != "1001" {
		t.Fatalf("failure evidence lost or promoted: %#v", result)
	}
	supplied[0].ProviderID = "projects/foreign-project/global/networks/example-network"
	writer.result = BootstrapPhaseResultV1{}
	if err := coordinator.failClaimWithEvidence(context.Background(), writer, claim, cause, supplied); !errors.Is(err, ErrInvalidBootstrapRecord) || writer.result.Schema != "" {
		t.Fatalf("foreign evidence accepted: %v", err)
	}
}

type interruptedNetworkLifecycle struct {
	coordinatorLifecyclePort
	interrupt context.CancelFunc
}

func (port *interruptedNetworkLifecycle) ExecuteClaimedStep(ctx context.Context, claim VerifiedPhaseClaim) (ClaimedStepObservation, error) {
	if claim.Record.StepID != "t1-network" {
		return port.coordinatorLifecyclePort.ExecuteClaimedStep(ctx, claim)
	}
	resources := []BootstrapResultResourceV1{coordinatorResultResource(claim.Record.Resources[0], ResultUnknown)}
	resources[0].NetworkCreation = networkEvidenceFixture(claim.Record.ClaimedAt)
	resources[0].NetworkCreation.Routes = nil
	port.interrupt()
	return ClaimedStepObservation{Resources: resources}, context.Canceled
}

func TestCoordinatorPersistsNetworkEvidenceAfterCancellation(t *testing.T) {
	coordinator, audit, state, _ := terminalCoordinatorFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	coordinator.options.LifecyclePort = &interruptedNetworkLifecycle{
		coordinatorLifecyclePort: coordinatorLifecyclePort{clock: coordinator.options.Clock}, interrupt: cancel}
	result, err := coordinator.Run(ctx)
	if !errors.Is(err, ErrBootstrapRecoveryRequired) || result.Status != "RECOVERY_REQUIRED" {
		t.Fatalf("run: %q %v", result.Status, err)
	}
	name, err := BootstrapResultObjectName(coordinator.options.Envelope.Environment, coordinator.options.Envelope.OperationID, "t1-network", 1)
	if err != nil {
		t.Fatal(err)
	}
	object, err := audit.Read(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	record, err := ParseBootstrapPhaseResultV1(object.Content)
	if err != nil {
		t.Fatal(err)
	}
	if record.Outcome != ResultUnknown || record.NextLifecycleState != ResultRecoveryRequired || record.Resources[0].NetworkCreation == nil ||
		record.Resources[0].NetworkCreation.IncarnationID != "1001" {
		t.Fatalf("durable creation evidence missing: %#v", record)
	}
	lockName := mustLockObjectName(t, coordinator.options.Envelope.Environment)
	lockObject, err := state.Read(context.Background(), lockName)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := ParseLockRecordV2(lockObject.Content)
	if err != nil || lock.State != LockStateHeld {
		t.Fatalf("ownership released after ambiguous creation: %v", err)
	}
}
