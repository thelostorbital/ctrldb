// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

func TestStorageCreationRefusesMissingOriginalAuthority(t *testing.T) {
	pub, key, permit, now := storagePermitFixture(t)
	raw, signature := signStoragePermit(t, key, permit)
	v, err := VerifyPBMStoragePermit(pub, raw, signature, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, service := range []*StartedPBM{nil, {}, {inputs: &StagedPBMInputs{}}} {
		got, err := service.ConfigureStorage(context.Background(), host.PBMStorageConfiguration{}, v)
		if err == nil || got != (PBMStorageReceipt{FailureStage: "storage-input"}) {
			t.Fatal("missing original authority admitted")
		}
	}
	a, _ := pbmReceiptFixture(t)
	a.job = &engineJob{}
	a.running = &hostdocker.ServiceRunningReceipt{PID: 4242}
	service := &StartedPBM{inputs: a.inputs, authority: a}
	if _, err := service.ConfigureStorage(context.Background(), host.PBMStorageConfiguration{}, v); err == nil {
		t.Fatal("unbound configuration admitted")
	}
	// A valid-looking protection digest must never replace native process proof.
	journal := &pbmStorageAuthority{service: service, protection: v}
	if journal.check(context.Background()) == nil {
		t.Fatal("protection fixture substituted for original running process")
	}
	c := a.inputs.inputs.claim
	for _, name := range []string{"pbm.storage.protection.json", "pbm.storage.admission.json", "pbm.storage.intent.json", "pbm.storage.result.json"} {
		if _, err := c.root.Lstat(name); !os.IsNotExist(err) {
			t.Fatal("refusal wrote storage evidence")
		}
	}
	if c.active != "mdb-pbm-init" {
		t.Fatal("refusal released continuous claim")
	}
}

func TestStorageIntentCannotAuthorizeAnUnboundConfiguration(t *testing.T) {
	intent := hostmongo.PBMStorageWriteIntent{ConfigID: "1234567890abcdef12345678", DocumentSHA256: strings.Repeat("a", 64), ConfigurationSHA256: strings.Repeat("b", 64), ManifestSHA256: strings.Repeat("c", 64), Epoch: hostmongo.Timestamp{Seconds: 1}}
	if validStorageIntent(intent, host.PBMStorageConfiguration{}) {
		t.Fatal("unbound configuration accepted")
	}
}

// Real filesystem custody checks; this does not establish live storage proof.
func TestStorageEvidenceCannotBeChanged(t *testing.T) {
	for _, name := range []string{"pbm.storage.protection.json", "pbm.storage.admission.json", "pbm.storage.intent.json", "pbm.storage.result.json"} {
		t.Run(name, func(t *testing.T) {
			a, _ := pbmReceiptFixture(t)
			c := a.inputs.inputs.claim
			for path, target := range map[string]*jobEvidence{"pbm.storage.protection.json": &a.storageProtection, "creation-fixture.json": &a.creationEvidence, "start-fixture.json": &a.startEvidence, "running-fixture.json": &a.runningEvidence, "pbm.storage.admission.json": &a.storageAdmission, "pbm.storage.intent.json": &a.storageIntent, "pbm.storage.result.json": &a.storageEvidence} {
				var err error
				*target, err = pbmWrite(c, path, map[string]string{"schema": "receipt-custody-fixture"})
				if err != nil {
					t.Fatal(err)
				}
			}
			if a.verifyRecordsLocked() != nil {
				t.Fatal("original receipts rejected")
			}
			if err := c.root.WriteFile(name, []byte("changed"), 0600); err != nil {
				t.Fatal(err)
			}
			if a.verifyRecordsLocked() == nil {
				t.Fatal("storage receipt drift accepted")
			}
		})
	}
}

// Exercises the production completion boundary with real durable file custody.
// It does not simulate a successful native database insert or prove live PBM.
func TestStorageCompletionPreservesRecordedEvidenceOnFailure(t *testing.T) {
	for _, fault := range []string{"cancelled", "lost-process", "readback-drift", "execution-failed", "no-receipt"} {
		t.Run(fault, func(t *testing.T) {
			a, _ := pbmReceiptFixture(t)
			c := a.inputs.inputs.claim
			a.storageAttempted = true
			a.job = &engineJob{}
			a.running = &hostdocker.ServiceRunningReceipt{PID: 4242}
			service := &StartedPBM{inputs: a.inputs, authority: a}
			_, _, permit, _ := storagePermitFixture(t)
			receipt := testStorageReceipt(permit, time.Now().UTC())
			receipt.ClaimSHA256 = c.Digest()
			var err error
			a.storageEvidence, err = pbmWrite(c, "pbm.storage.result.json", receipt)
			if err != nil {
				t.Fatal(err)
			}
			j := &pbmStorageAuthority{service: service, receipt: receipt}
			observed := receipt.Observed
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var executionErr error
			switch fault {
			case "cancelled":
				cancel()
			case "readback-drift":
				observed.ConfigID = strings.Repeat("f", 24)
			case "execution-failed":
				executionErr = errors.New("synthetic late failure")
			case "no-receipt":
				j.receipt = PBMStorageReceipt{}
			}
			got, err := j.finish(ctx, observed, executionErr)
			if err == nil {
				t.Fatal("failed completion reported success")
			}
			if !validStorageFailureStage(got.FailureStage) {
				t.Fatal("missing bounded failure stage")
			}
			got.FailureStage = ""
			if got != j.receipt {
				t.Fatal("original receipt discarded or replaced with drifted readback")
			}
			if fault != "no-receipt" {
				raw, err := json.Marshal(got)
				if err != nil || string(raw) != string(a.storageEvidence.data) {
					t.Fatal("receipt differs from durable evidence")
				}
			}
			if !a.storageAttempted || c.active != "mdb-pbm-init" {
				t.Fatal("failure reset attempt or released original claim")
			}
			if err := verifyEngineRecord(c.root, a.storageEvidence.name, a.storageEvidence.data, a.storageEvidence.identity); err != nil {
				t.Fatal("failure changed durable evidence", err)
			}
		})
	}
}
