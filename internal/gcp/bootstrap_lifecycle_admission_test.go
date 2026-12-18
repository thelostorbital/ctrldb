// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

func lifecycleAdmissionOptions(t *testing.T) BootstrapLifecyclePortOptions {
	t.Helper()
	port, _, _, _, _, _, _, _ := lifecyclePortFixture(t, storageFixturePlan(t), nil)
	return BootstrapLifecyclePortOptions{Envelope: port.envelope, Configuration: port.configuration, Read: port.read, Network: port.network, IAM: port.iam, Delegate: port.delegate, Clock: port.clock}
}

func TestLifecycleAdmissionRejectsInvalidEnvelopeSeal(t *testing.T) {
	for _, fault := range []string{"missing seal", "wrong seal", "changed seal time"} {
		t.Run(fault, func(t *testing.T) {
			options := lifecycleAdmissionOptions(t)
			switch fault {
			case "missing seal":
				options.Envelope.EnvelopeSHA256 = ""
			case "wrong seal":
				options.Envelope.EnvelopeSHA256 = hexRepeat("f")
			case "changed seal time":
				options.Envelope.SealedAt = options.Envelope.SealedAt.Add(time.Second)
			}
			if _, err := NewBootstrapLifecyclePort(options); err == nil {
				t.Fatal("modified envelope admitted")
			}
		})
	}
}

func TestLifecycleAdmissionDetachesEnvelope(t *testing.T) {
	options := lifecycleAdmissionOptions(t)
	original, err := json.Marshal(options.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	port, err := NewBootstrapLifecyclePort(options)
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
