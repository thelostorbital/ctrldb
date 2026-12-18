// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

func recordAdmissionOptions(t *testing.T) BootstrapAuditStoreOptions {
	t.Helper()
	storage, _ := testStorageClient(t)
	plan := storagePermissionFixturePlan(t, true)
	return BootstrapAuditStoreOptions{
		Envelope: verifiedClaimEnvelope(t, plan), Configuration: validHarnessConfiguration(t),
		Storage: storage, Read: &ReadClient{}, IAM: &IAMClient{},
	}
}

func TestBootstrapRecordAdmissionRejectsInvalidEnvelopeSeal(t *testing.T) {
	for _, fault := range []string{"missing seal", "wrong seal", "changed seal time"} {
		t.Run(fault, func(t *testing.T) {
			options := recordAdmissionOptions(t)
			switch fault {
			case "missing seal":
				options.Envelope.EnvelopeSHA256 = ""
			case "wrong seal":
				options.Envelope.EnvelopeSHA256 = hexRepeat("f")
			case "changed seal time":
				options.Envelope.SealedAt = options.Envelope.SealedAt.Add(time.Second)
			}
			if _, err := newBootstrapRecordAuthority(options); err == nil {
				t.Fatal("modified envelope admitted")
			}
		})
	}
}

func TestBootstrapRecordAdmissionDetachesEnvelope(t *testing.T) {
	options := recordAdmissionOptions(t)
	original, err := json.Marshal(options.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	port, err := newBootstrapRecordAuthority(options)
	if err != nil {
		t.Fatal(err)
	}
	options.Envelope.Plan[0] = 33
	options.Envelope.FirstJournalEntry[0] = 33
	options.Envelope.ExpectedObservations[0].Name = "foreign-resource"
	retained, err := json.Marshal(port.envelope)
	if err != nil || !bytes.Equal(original, retained) {
		t.Fatal("caller changed admitted envelope", err)
	}
}
