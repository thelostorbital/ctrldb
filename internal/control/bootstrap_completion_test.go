// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/domain"
)

type completionFaultStore struct {
	AuditEvidenceStore
	name    AuditObjectName
	fault   string
	creates int
	cancel  context.CancelFunc
}

type completionMutatingLifecycle struct {
	BootstrapLifecycleMutationPort
	mutate func() error
}

func (port completionMutatingLifecycle) Finalize(ctx context.Context, envelope BootstrapEnvelopeV2, lock BootstrapLockHandleV2, release RecordRefV1) error {
	if err := port.BootstrapLifecycleMutationPort.Finalize(ctx, envelope, lock, release); err != nil {
		return err
	}
	return port.mutate()
}

func TestBootstrapCompletionRevalidatesAfterFinalizer(t *testing.T) {
	for _, fault := range []string{"lock incarnation", "claim lineage"} {
		t.Run(fault, func(t *testing.T) {
			coordinator, audit, state, lifecycle := terminalCoordinatorFixture(t)
			coordinator.options.LifecyclePort = completionMutatingLifecycle{lifecycle, func() error {
				if fault == "claim lineage" {
					rewriteTerminalClaimAndResult(t, audit, coordinator.options.Envelope, func(claim *BootstrapPhaseClaimV1) {
						claim.ExecutingIdentity = domain.IdentityVM
					})
					return nil
				}
				name, err := LockObjectName(coordinator.options.Envelope.Environment)
				if err != nil {
					return err
				}
				object, err := state.Read(context.Background(), name)
				if err != nil {
					return err
				}
				_, err = state.CompareAndSwap(context.Background(), name, object.Descriptor.Generation, object.Content)
				return err
			}}
			result, err := coordinator.Run(context.Background())
			if !errors.Is(err, ErrBootstrapReleasePending) || result.Status == string(domain.OperationComplete) || result.CompletionRecord.Name != "" {
				t.Fatalf("changed terminal lineage accepted: status=%s err=%v", result.Status, err)
			}
			name, err := OperationRecordObjectName(coordinator.options.Envelope.Environment, coordinator.options.Envelope.OperationID)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := audit.Read(context.Background(), name); !errors.Is(err, ErrObjectNotFound) {
				t.Fatal("completion published after terminal lineage changed", err)
			}
		})
	}
}

func (store *completionFaultStore) Create(ctx context.Context, name AuditObjectName, content []byte) (ObjectDescriptor, error) {
	if name != store.name {
		return store.AuditEvidenceStore.Create(ctx, name, content)
	}
	store.creates++
	if store.fault == "denied" {
		return ObjectDescriptor{}, errors.New("synthetic final write denied")
	}
	descriptor, err := store.AuditEvidenceStore.Create(ctx, name, content)
	if store.fault == "ambiguous" && err == nil {
		return ObjectDescriptor{}, context.DeadlineExceeded
	}
	return descriptor, err
}

func (store *completionFaultStore) Read(ctx context.Context, name AuditObjectName) (StoredObject, error) {
	object, err := store.AuditEvidenceStore.Read(ctx, name)
	if name == store.name && err == nil {
		switch store.fault {
		case "canceled read":
			store.cancel()
		case "read denied":
			return StoredObject{}, errors.New("synthetic read denied")
		case "replacement":
			object.Descriptor.Generation++
		case "corruption":
			object.Content = []byte("{}")
		}
	}
	return object, err
}

func TestBootstrapCompletionRequiresExactDurableReadback(t *testing.T) {
	for _, fault := range []string{"none", "denied", "ambiguous", "read denied", "replacement", "corruption", "existing", "canceled read"} {
		t.Run(fault, func(t *testing.T) {
			coordinator, audit, _, _ := terminalCoordinatorFixture(t)
			name, _ := OperationRecordObjectName(coordinator.options.Envelope.Environment, coordinator.options.Envelope.OperationID)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			wrapper := &completionFaultStore{AuditEvidenceStore: audit, name: name, fault: fault, cancel: cancel}
			coordinator.options.AuditStore = wrapper
			if fault == "existing" {
				if _, err := audit.Create(context.Background(), name, []byte("preserve previous record")); err != nil {
					t.Fatal(err)
				}
			}
			result, err := coordinator.Run(ctx)
			if wrapper.creates != 1 {
				t.Fatalf("final writes=%d", wrapper.creates)
			}
			if fault != "none" {
				if !errors.Is(err, ErrBootstrapReleasePending) || result.Status == string(domain.OperationComplete) || result.CompletionRecord.Name != "" {
					t.Fatalf("unverified final result: %s %v", result.Status, err)
				}
				lock, readErr := coordinator.lock.ReadExact(context.Background())
				if readErr != nil || lock.Record.State != LockStateReleased {
					t.Fatal("release evidence lost")
				}
				if fault == "ambiguous" {
					object, readErr := audit.Read(context.Background(), name)
					if readErr != nil {
						t.Fatal("ambiguous successful upload lost")
					}
					if _, parseErr := ParseBootstrapCompletionV1(object.Content); parseErr != nil {
						t.Fatal(parseErr)
					}
				}
				if fault == "existing" {
					object, readErr := audit.Read(context.Background(), name)
					if readErr != nil || !bytes.Equal(object.Content, []byte("preserve previous record")) {
						t.Fatal("existing record overwritten")
					}
				}
				return
			}
			if err != nil || result.Status != string(domain.OperationComplete) {
				t.Fatalf("completion: %v", err)
			}
			object, err := audit.Read(context.Background(), name)
			if err != nil {
				t.Fatal(err)
			}
			record, err := ParseBootstrapCompletionV1(object.Content)
			if err != nil || record.ReleaseResult != result.ReleaseResult || record.ReleasedLock != result.FinalLock.Descriptor ||
				record.RecordSHA256 != result.CompletionRecord.RecordSHA256 || ProviderDescriptor(object.Descriptor) != result.CompletionRecord.Descriptor {
				t.Fatalf("final receipt mismatch: %v", err)
			}
			for _, corrupt := range [][]byte{
				append(append([]byte(nil), object.Content...), []byte(" {}")...),
				bytes.Replace(object.Content, []byte("\"schema\":"), []byte("\"extra\":true,\"schema\":"), 1),
				bytes.Replace(object.Content, []byte("\"schema\":"), []byte("\"schema\":null,\"schema\":"), 1),
				bytes.Replace(object.Content, []byte(record.InventorySHA256), []byte(repeatHex("f")), 1),
			} {
				if _, err := ParseBootstrapCompletionV1(corrupt); err == nil {
					t.Fatal("corrupt completion accepted")
				}
			}
		})
	}
}
