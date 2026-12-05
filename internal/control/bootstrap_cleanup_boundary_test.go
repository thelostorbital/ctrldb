// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"errors"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/domain"
)

type cleanupListingFault struct {
	AuditEvidenceStore
	prefix TypedAuditPrefix
}

func (store cleanupListingFault) List(ctx context.Context, prefix TypedAuditPrefix) ([]AuditObjectName, error) {
	if prefix == store.prefix {
		return nil, errors.New("synthetic cleanup listing unavailable")
	}
	return store.AuditEvidenceStore.List(ctx, prefix)
}

func TestCleanupBoundaryPreventsCleanCompletion(t *testing.T) {
	for _, boundary := range []string{"held", "quiescent", "released", "finalized"} {
		for _, fault := range []string{"cleanup entry", "listing unavailable"} {
			t.Run(boundary+"/"+fault, func(t *testing.T) {
				coordinator, audit, _, lifecycle := terminalCoordinatorFixture(t)
				envelope := coordinator.options.Envelope
				prefix, err := BootstrapCleanupPrefix(envelope.Environment, envelope.OperationID)
				if err != nil {
					t.Fatal(err)
				}
				inject := func() error {
					if fault == "listing unavailable" {
						coordinator.options.AuditStore = cleanupListingFault{audit, prefix}
						return nil
					}
					// Any cleanup entry blocks, even malformed content. Parsing it
					// successfully is not a prerequisite for preserving uncertainty.
					_, err := audit.Create(context.Background(), AuditObjectName{value: prefix.value + "unknown.json"}, []byte("malformed cleanup evidence"))
					return err
				}
				switch boundary {
				case "quiescent":
					lifecycle.quiescenceHook = func(call int) (bool, error) {
						if call == 1 {
							return true, inject()
						}
						return true, nil
					}
				case "finalized":
					coordinator.options.LifecyclePort = completionMutatingLifecycle{lifecycle, inject}
				default:
					lifecycle.documentHook = func(lock BootstrapLockHandleV2) error {
						if lock.Record.State == boundary {
							return inject()
						}
						return nil
					}
				}
				result, err := coordinator.Run(context.Background())
				wantError, wantLock := ErrBootstrapReleasePending, LockStateReleased
				if boundary == "held" || boundary == "quiescent" {
					wantError, wantLock = ErrBootstrapRecoveryRequired, LockStateHeld
				}
				if !errors.Is(err, wantError) || result.Status == string(domain.OperationComplete) || result.CompletionRecord.Name != "" {
					t.Fatalf("cleanup boundary accepted: status=%s err=%v", result.Status, err)
				}
				lock, err := coordinator.lock.ReadExact(context.Background())
				if err != nil || lock.Record.State != wantLock {
					t.Fatal("cleanup rejection changed lock boundary", err)
				}
				name, err := OperationRecordObjectName(envelope.Environment, envelope.OperationID)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := audit.Read(context.Background(), name); !errors.Is(err, ErrObjectNotFound) {
					t.Fatal("cleanup path published completion", err)
				}
			})
		}
	}
}

func TestCleanupBoundaryIsScopedToExactOperation(t *testing.T) {
	coordinator, audit, _, lifecycle := terminalCoordinatorFixture(t)
	lifecycle.documentHook = func(lock BootstrapLockHandleV2) error {
		if lock.Record.State != LockStateHeld {
			return nil
		}
		for _, identity := range [][2]string{{"foreign", coordinator.options.Envelope.OperationID}, {coordinator.options.Envelope.Environment, "op-ffffffffffffffff"}} {
			prefix, err := BootstrapCleanupPrefix(identity[0], identity[1])
			if err != nil {
				return err
			}
			if _, err := audit.Create(context.Background(), AuditObjectName{value: prefix.value + "unknown.json"}, []byte("foreign cleanup evidence")); err != nil {
				return err
			}
		}
		return nil
	}
	result, err := coordinator.Run(context.Background())
	if err != nil || result.Status != string(domain.OperationComplete) {
		t.Fatal("foreign cleanup blocked the exact operation", err)
	}
}
