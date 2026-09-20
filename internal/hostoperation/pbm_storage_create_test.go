// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"os"
	"strings"
	"testing"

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
		if err == nil || got != (PBMStorageReceipt{}) {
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
