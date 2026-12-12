// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"os"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

// Real production stop paths retain acknowledged partial progress. This fixture
// does not claim that a native database insert or protected host check succeeded.
func TestStorageHostStepFailureCannotReviveOrDiscardAcknowledgement(t *testing.T) {
	for _, fault := range []string{"nil-context", "cancelled", "missing-permit", "host-recovery", "close"} {
		t.Run(fault, func(t *testing.T) {
			_, _, permit, now := storagePermitFixture(t)
			stored := testStorageReceipt(permit, now)
			progress := hostmongo.PBMStorageCreationProgress{CompletedStep: "record", Intent: stored.Intent, InsertDispatched: true, InsertAcknowledged: true, InsertDispatchedAt: now, InsertAcknowledgedAt: now, Observed: stored.Observed}
			state := &pbmStorageStepState{progress: progress, authority: pbmStorageAuthority{receipt: stored}}
			a := &pbmServiceAuthority{job: &engineJob{}, storageSteps: state, storageAttempted: true, storageEvidence: jobEvidence{data: []byte("recorded partial result")}}
			service := &StartedPBM{authority: a}
			initialized := &InitializedHost{pbm: service}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var got PBMStorageStepReceipt
			var err error
			switch fault {
			case "nil-context":
				//nolint:staticcheck // Deliberately exercise an invalid nil caller context.
				got, err = service.ConfigureStorageStep(nil, host.PBMStorageConfiguration{}, nil)
			case "cancelled":
				cancel()
				got, err = service.ConfigureStorageStep(ctx, host.PBMStorageConfiguration{}, nil)
			case "missing-permit":
				got, err = service.ConfigureStorageStep(ctx, host.PBMStorageConfiguration{}, nil)
			case "host-recovery":
				got, err = initialized.StorageStep(ctx, host.PBMStorageConfiguration{}, &SignedPBMStorageStepProtection{})
			case "close":
				initialized.Close()
				got, err = service.ConfigureStorageStep(ctx, host.PBMStorageConfiguration{}, nil)
			}
			if err == nil || !state.stopped || !a.storageAttempted || got.Complete || got.Progress != progress || got.Storage != stored || !validStorageFailureStage(got.FailureStage) {
				t.Fatal("terminal failure lost original progress or reopened admission", got, err)
			}
			if !a.storageStepsIncomplete() {
				t.Fatal("partial durable record unlocked storage completion")
			}
			got, err = service.ConfigureStorageStep(context.Background(), host.PBMStorageConfiguration{}, &SignedPBMStorageStepProtection{})
			if err == nil || got.Progress != progress || got.Storage != stored || state.chain.Complete() {
				t.Fatal("new context revived failed session or lost acknowledgement")
			}
		})
	}
}

func TestStorageStepEvidenceRetainsFilesystemCustody(t *testing.T) {
	for _, step := range PBMStorageSteps() {
		t.Run(step, func(t *testing.T) {
			a, _ := pbmReceiptFixture(t)
			c := a.inputs.inputs.claim
			for name, target := range map[string]*jobEvidence{"creation-fixture.json": &a.creationEvidence, "start-fixture.json": &a.startEvidence, "running-fixture.json": &a.runningEvidence} {
				var err error
				*target, err = pbmWrite(c, name, map[string]string{"schema": "custody-fixture"})
				if err != nil {
					t.Fatal(err)
				}
			}
			a.storageSteps = &pbmStorageStepState{}
			name := "pbm.storage.step." + step + ".protection.json"
			e, err := pbmWrite(c, name, map[string]string{"schema": "step-custody-fixture"})
			if err != nil {
				t.Fatal(err)
			}
			a.storageSteps.evidence = append(a.storageSteps.evidence, e)
			if a.verifyRecordsLocked() != nil {
				t.Fatal("original step evidence refused")
			}
			if err := c.root.WriteFile(name, []byte("changed"), 0600); err != nil {
				t.Fatal(err)
			}
			if a.verifyRecordsLocked() == nil {
				t.Fatal("altered prior-step permit accepted")
			}
			if c.active != "mdb-pbm-init" {
				t.Fatal("custody failure released original claim")
			}
		})
	}
}

func TestStorageStepRefusalCreatesNoStorageRecords(t *testing.T) {
	a, _ := pbmReceiptFixture(t)
	a.job = &engineJob{}
	service := &StartedPBM{inputs: a.inputs, authority: a}
	for _, permit := range []*SignedPBMStorageStepProtection{nil, {}} {
		got, err := service.ConfigureStorageStep(context.Background(), host.PBMStorageConfiguration{}, permit)
		if err == nil || got.Complete || a.storageAttempted || a.storageSteps != nil {
			t.Fatal("unbound input admitted")
		}
	}
	c := a.inputs.inputs.claim
	for _, name := range []string{"pbm.storage.protection.json", "pbm.storage.admission.json", "pbm.storage.intent.json", "pbm.storage.result.json", "pbm.storage.step.admit.result.json"} {
		if _, err := c.root.Lstat(name); !os.IsNotExist(err) {
			t.Fatal("input refusal wrote evidence", name)
		}
	}
	if c.active != "mdb-pbm-init" {
		t.Fatal("input refusal released original claim")
	}
}
