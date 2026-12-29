// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

func TestServiceAccountCreationRecordRejectsTampering(t *testing.T) {
	base, err := ParseBootstrapPhaseResultV1(fixtureProtocolDocuments(t)["result"].encoded)
	if err != nil {
		t.Fatal(err)
	}
	base.Resources[0].ProviderID = "projects/example-project/serviceAccounts/test-operator@example-project.iam.gserviceaccount.com"
	base.Resources[0].ServiceAccountCreation = &BootstrapServiceAccountCreationV1{UniqueID: "123456789012345678901"}
	_, data, err := SealBootstrapPhaseResultV1(base)
	if err != nil {
		t.Fatal(err)
	}
	for _, hostile := range [][]byte{
		bytes.Replace(data, []byte(`"uniqueId":"123456789012345678901"`), []byte(`"uniqueId":"999999999999999999999"`), 1),
		bytes.Replace(data, []byte(`"uniqueId":`), []byte(`"extra":true,"uniqueId":`), 1),
		bytes.Replace(data, []byte(`"uniqueId":`), []byte(`"uniqueId":"1","uniqueId":`), 1),
	} {
		if _, err := ParseBootstrapPhaseResultV1(hostile); !errors.Is(err, ErrInvalidBootstrapRecord) {
			t.Fatal("accepted corrupt evidence", err)
		}
	}
	for name, mutate := range map[string]func(*BootstrapResultResourceV1){
		"zero":         func(r *BootstrapResultResourceV1) { r.ServiceAccountCreation.UniqueID = "0" },
		"leading zero": func(r *BootstrapResultResourceV1) { r.ServiceAccountCreation.UniqueID = "0123" },
		"foreign project": func(r *BootstrapResultResourceV1) {
			r.ProviderID = "projects/foreign-project/serviceAccounts/test-operator@example-project.iam.gserviceaccount.com"
		},
		"foreign account": func(r *BootstrapResultResourceV1) {
			r.ProviderID = "projects/example-project/serviceAccounts/test-operator@foreign-project.iam.gserviceaccount.com"
		},
		"existing": func(r *BootstrapResultResourceV1) { r.Outcome = ResultDesired },
	} {
		t.Run(name, func(t *testing.T) {
			value, err := ParseBootstrapPhaseResultV1(data)
			if err != nil {
				t.Fatal(err)
			}
			mutate(&value.Resources[0])
			if _, _, err := SealBootstrapPhaseResultV1(value); !errors.Is(err, ErrInvalidBootstrapRecord) {
				t.Fatal("accepted invalid evidence", err)
			}
		})
	}
}

type interruptedIAMLifecycle struct {
	coordinatorLifecyclePort
	interrupt context.CancelFunc
}

func (port *interruptedIAMLifecycle) ExecuteClaimedStep(ctx context.Context, claim VerifiedPhaseClaim) (ClaimedStepObservation, error) {
	if claim.Record.StepID != "t5-identities" {
		return port.coordinatorLifecyclePort.ExecuteClaimedStep(ctx, claim)
	}
	resources := make([]BootstrapResultResourceV1, len(claim.Record.Resources))
	for index, expected := range claim.Record.Resources {
		resources[index] = coordinatorResultResource(expected, ResultUnknown)
		if expected.Kind == bootstrap.ResourceServiceAccount {
			resources[index].ServiceAccountCreation = &BootstrapServiceAccountCreationV1{UniqueID: "123456789012345678901"}
			break
		}
	}
	// All resources still need an explicit conservative failure result.
	for index, expected := range claim.Record.Resources {
		if resources[index].ResourceID == "" {
			resources[index] = coordinatorResultResource(expected, ResultUnknown)
		}
	}
	port.interrupt()
	return ClaimedStepObservation{Resources: resources}, context.Canceled
}

func TestCoordinatorPersistsServiceAccountIdentityAfterCancellation(t *testing.T) {
	coordinator, audit, state, _ := terminalCoordinatorFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	coordinator.options.LifecyclePort = &interruptedIAMLifecycle{
		coordinatorLifecyclePort: coordinatorLifecyclePort{clock: coordinator.options.Clock}, interrupt: cancel}
	result, err := coordinator.Run(ctx)
	if !errors.Is(err, ErrBootstrapRecoveryRequired) || result.Status != "RECOVERY_REQUIRED" {
		t.Fatalf("run: %s %v", result.Status, err)
	}
	name, err := BootstrapResultObjectName(coordinator.options.Envelope.Environment, coordinator.options.Envelope.OperationID, "t5-identities", 1)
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
	found := 0
	for _, resource := range record.Resources {
		if resource.Outcome != ResultUnknown {
			t.Fatal("failure promoted to success")
		}
		if resource.ServiceAccountCreation != nil {
			found++
			if resource.ServiceAccountCreation.UniqueID != "123456789012345678901" {
				t.Fatal("lost original identity")
			}
		}
	}
	if found != 1 || record.NextLifecycleState != ResultRecoveryRequired {
		t.Fatal("lost recovery evidence")
	}
	lockObject, err := state.Read(context.Background(), mustLockObjectName(t, coordinator.options.Envelope.Environment))
	if err != nil {
		t.Fatal(err)
	}
	lock, err := ParseLockRecordV2(lockObject.Content)
	if err != nil || lock.State != LockStateHeld {
		t.Fatal("ownership released after interrupted IAM", err)
	}
}
