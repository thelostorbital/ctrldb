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

type controllableTicker struct {
	ticks   chan time.Time
	stopped chan struct{}
}

func (ticker *controllableTicker) Chan() <-chan time.Time { return ticker.ticks }
func (ticker *controllableTicker) Stop() {
	select {
	case <-ticker.stopped:
	default:
		close(ticker.stopped)
	}
}

func TestOwnershipManagerSerializesHandoffRenewalContinuityAndRelease(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clock := &coordinatorClock{now: fixtureNow.Add(3 * time.Minute)}
	envelope := fixtureEnvelopeV2(t)
	audit := NewMemoryAuditStoreWithClock(clock.Now)
	controlStore := NewMemoryControlStoreWithClock(clock.Now)
	protocol, err := NewAuditProtocolStore(audit, envelope)
	if err != nil {
		t.Fatal(err)
	}
	authorizationName, _ := BootstrapApprovalObjectName(envelope.Environment, envelope.OperationID)
	approvalBytes, _ := jsonBytes(envelope.Approval)
	authorizationDescriptor, err := audit.Create(ctx, authorizationName, approvalBytes)
	if err != nil {
		t.Fatal(err)
	}
	owner := BootstrapOwnerV1{
		Schema: BootstrapOwnerSchemaV1, Project: envelope.Project, Environment: envelope.Environment,
		WorkflowID: envelope.WorkflowID, OperationID: envelope.OperationID, PlanID: envelope.PlanID,
		PlanV1Hash: envelope.PlanV1Hash, PlanDocumentSHA256: envelope.PlanDocumentSHA256,
		ContractHash: envelope.ContractHash, EnvelopeSHA256: envelope.EnvelopeSHA256,
		EnvelopeBindingSHA256: envelope.EnvelopeBindingSHA256, Epoch: 1, Holder: fixtureHolderV2(),
		AuthorizationRef: RecordRefV1{Name: authorizationName.String(), Descriptor: ProviderDescriptor(authorizationDescriptor), RecordSHA256: envelope.Approval.RecordSHA256},
		StartPhase:       string(domain.BootstrapLifecyclePrelockOwner),
	}
	owner, _, err = SealBootstrapOwnerV1(owner)
	if err != nil {
		t.Fatal(err)
	}
	ownerRef, err := protocol.ElectEpochOne(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	lockStore, _ := NewEnvironmentLockStore(controlStore, envelope.Environment)
	ticker := &controllableTicker{ticks: make(chan time.Time, 4), stopped: make(chan struct{})}
	manager, err := NewOwnershipManager(OwnershipManagerOptions{
		Context: ctx, Envelope: envelope, Owner: owner, OwnerRef: ownerRef,
		OwnerStore: protocol, LockStore: lockStore, Clock: clock.Now, Ticker: ticker,
		CLIVersion: "v0.0.0-test",
	})
	if err != nil {
		t.Fatal(err)
	}

	held, err := NewHeldLockRecordV2(envelope, owner.Holder, strings.Repeat("2", 32), clock.Now(), envelope.Approval.ValidUntil, "v0.0.0-test")
	if err != nil {
		t.Fatal(err)
	}
	created, err := lockStore.CreateHeld(ctx, held)
	if err != nil {
		t.Fatal(err)
	}
	firstRenewal, err := manager.Adopt(ctx, created)
	if err != nil || firstRenewal.Descriptor.Generation <= created.Descriptor.Generation {
		t.Fatalf("Adopt() = %#v, %v", firstRenewal, err)
	}
	if err := manager.CompleteAdoption(ctx); err != nil {
		t.Fatal(err)
	}
	if err := manager.CompleteAdoption(ctx); !errors.Is(err, ErrInvalidBootstrapRecord) {
		t.Fatalf("second CompleteAdoption() error = %v", err)
	}

	ticker.ticks <- clock.Advance(BootstrapHeartbeatInterval)
	postTick, _, mode, err := manager.Snapshot(ctx)
	if err != nil || mode != string(ownershipLockV2) {
		t.Fatalf("Snapshot() mode=%q, err=%v", mode, err)
	}
	if postTick.Descriptor.Generation < firstRenewal.Descriptor.Generation {
		t.Fatalf("tick regressed generation: %d < %d", postTick.Descriptor.Generation, firstRenewal.Descriptor.Generation)
	}
	continuous, err := manager.ProveContinuity(ctx)
	if err != nil || continuous.Record.State != LockStateHeld ||
		continuous.Record.AcquisitionID != created.Record.AcquisitionID ||
		continuous.Descriptor.Generation <= firstRenewal.Descriptor.Generation {
		t.Fatalf("ProveContinuity() = %#v, %v", continuous, err)
	}
	released, err := manager.Release(ctx)
	if err != nil || released.Record.State != LockStateReleased || released.Descriptor.Generation <= continuous.Descriptor.Generation {
		t.Fatalf("Release() = %#v, %v", released, err)
	}
	select {
	case <-ticker.stopped:
	case <-time.After(time.Second):
		t.Fatal("ownership ticker was not stopped after release")
	}
	if _, err := lockStore.CreateHeld(ctx, held); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("released lock was reacquired by create-only: %v", err)
	}
}

func jsonBytes(value any) ([]byte, error) {
	return json.Marshal(value)
}
