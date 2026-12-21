// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

type quiescenceReaderFixture struct {
	storage                                   hostmongo.PBMStorageSnapshot
	fault                                     string
	storageReads, availabilityReads, rechecks int
	visit                                     func()
	change                                    func()
}

func (r *quiescenceReaderFixture) ObservePBMStorage(context.Context) (hostmongo.PBMStorageSnapshot, error) {
	r.storageReads++
	r.visit()
	if r.fault == "storage unavailable" {
		return hostmongo.PBMStorageSnapshot{}, errors.New("unavailable")
	}
	s := r.storage
	if r.fault == "storage drift" && r.storageReads == 2 {
		s.Epoch.Increment++
	}
	return s, nil
}
func (r *quiescenceReaderFixture) CheckAvailability(context.Context, hostmongo.Timestamp) error {
	r.availabilityReads++
	r.visit()
	if r.fault == "active backup" || r.fault == "second lock read" && r.availabilityReads == 2 {
		return errors.New("active PBM work")
	}
	if r.change != nil && r.availabilityReads == 2 {
		r.change()
	}
	return nil
}
func (r *quiescenceReaderFixture) Recheck(context.Context) error {
	r.rechecks++
	r.visit()
	if r.fault == "enrollment drift" && r.rechecks == 2 {
		return errors.New("changed")
	}
	return nil
}

func TestAutomationQuiescenceRequiresGateCompletedHistoryAndLivePBMChecks(t *testing.T) {
	desired := automationRecordsDesired(t)
	for _, fault := range []string{"", "pending command without PBM lock", "storage unavailable", "storage drift", "active backup", "second lock read", "enrollment drift", "history changes", "closed gate", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			intent, _, _ := completedAutomationFixture(t, root, desired, time.Now().UTC().Add(-time.Hour))
			address := automationGateTestAddress(t)
			gate, err := listenAutomationGate(ctx, address)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = gate.close() }()
			reader := &quiescenceReaderFixture{fault: fault, storage: hostmongo.PBMStorageSnapshot{ConfigID: strings.Repeat("1", 24), DocumentSHA256: strings.Repeat("a", 64), ConfigurationSHA256: desired.SHA256(), Epoch: hostmongo.Timestamp{Seconds: 100, Increment: 1}}}
			reader.visit = func() {
				other, err := listenAutomationGate(context.Background(), address)
				if other != nil {
					_ = other.close()
				}
				if err == nil {
					t.Fatal("PBM read ran outside the host gate")
				}
			}
			switch fault {
			case "pending command without PBM lock":
				if err := root.Remove(automationDirectory + "/backup-" + intent.Day + ".completed.json"); err != nil {
					t.Fatal(err)
				}
			case "history changes":
				reader.change = func() {
					if err := root.Remove(automationDirectory + "/backup-" + intent.Day + ".completed.json"); err != nil {
						t.Fatal(err)
					}
				}
			case "closed gate":
				_ = gate.close()
			case "canceled":
				cancel()
			}
			result, step, err := observeQuiescentAutomationStep(ctx, gate, root, desired, reader)
			// Each refusal names its fixed host step for live diagnosis.
			wantStep := map[string]int{"": 0, "pending command without PBM lock": 12, "storage unavailable": 13, "storage drift": 15, "active backup": 14, "second lock read": 16, "enrollment drift": 18, "history changes": 17, "closed gate": 11, "canceled": 11}[fault]
			if step != wantStep {
				t.Fatalf("refusal step %d want %d", step, wantStep)
			}
			if fault == "" {
				if err != nil || result.CompletedRuns != 1 || reader.storageReads != 2 || reader.availabilityReads != 2 || reader.rechecks != 2 {
					t.Fatal("quiescence checks incomplete", err)
				}
			} else if err == nil || result != (automationRecordSet{}) {
				t.Fatal("unsafe quiescence", err)
			}
			if fault == "pending command without PBM lock" && reader.availabilityReads != 0 {
				t.Fatal("pending command was treated as a live-lock-only check")
			}
			if (fault == "closed gate" || fault == "canceled") && reader.rechecks != 0 {
				t.Fatal("reads after failed admission")
			}
		})
	}
}
