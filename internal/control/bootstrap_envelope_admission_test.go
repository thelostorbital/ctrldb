// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

func TestBootstrapEnvelopeAdmissionIntegrityAndOwnership(t *testing.T) {
	admissions := map[string]func(BootstrapEnvelopeV2) (BootstrapEnvelopeV2, error){
		"coordinator": func(e BootstrapEnvelopeV2) (BootstrapEnvelopeV2, error) {
			clock := func() time.Time { return fixtureNow }
			audit := NewMemoryAuditStoreWithClock(clock)
			store := NewMemoryControlStoreWithClock(clock)
			lock, err := NewEnvironmentLockStore(store, e.Environment)
			if err != nil {
				return BootstrapEnvelopeV2{}, err
			}
			buckets := newCoordinatorBucketPorts(clock, e, lock)
			p, err := NewBootstrapCoordinator(BootstrapCoordinatorOptions{
				Envelope: e, Directory: fixtureStateDirectory(t), Holder: fixtureHolderV2(), AcquisitionID: "22222222222222222222222222222222", CLIVersion: "v0.0.0-test", Clock: clock,
				AuditCreator: buckets, ControlObserver: buckets, AuditStore: audit, ControlStore: store, MutationPort: buckets, LifecyclePort: &coordinatorLifecyclePort{clock: clock}, PermissionProver: coordinatorPermissionProver{clock: clock},
			})
			if err != nil {
				return BootstrapEnvelopeV2{}, err
			}
			return p.options.Envelope, nil
		},
		"audit protocol": func(e BootstrapEnvelopeV2) (BootstrapEnvelopeV2, error) {
			p, err := NewAuditProtocolStore(NewMemoryAuditStoreWithClock(func() time.Time { return fixtureNow }), e)
			if err != nil {
				return BootstrapEnvelopeV2{}, err
			}
			return p.envelope, nil
		},
		"pending bridge": func(e BootstrapEnvelopeV2) (BootstrapEnvelopeV2, error) {
			p, err := NewPendingHarnessBridge(NewMemoryControlStoreWithClock(func() time.Time { return fixtureNow }), NewMemoryAuditStoreWithClock(func() time.Time { return fixtureNow }), e)
			if err != nil {
				return BootstrapEnvelopeV2{}, err
			}
			return p.envelope, nil
		},
	}
	for name, admit := range admissions {
		t.Run(name, func(t *testing.T) {
			for _, fault := range []string{"missing seal", "wrong seal", "changed time", "caller mutation"} {
				t.Run(fault, func(t *testing.T) {
					e := fixtureEnvelopeV2(t)
					original, err := json.Marshal(e)
					if err != nil {
						t.Fatal(err)
					}
					switch fault {
					case "missing seal":
						e.EnvelopeSHA256 = ""
					case "wrong seal":
						e.EnvelopeSHA256 = repeatHex("f")
					case "changed time":
						e.SealedAt = e.SealedAt.Add(time.Second)
					}
					retained, err := admit(e)
					if fault != "caller mutation" {
						if err == nil {
							t.Fatal("invalid original seal accepted")
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					e.Plan[0] = 33
					e.FirstJournalEntry[0] = 33
					e.ExpectedObservations[0].Name = "foreign-resource"
					encoded, err := json.Marshal(retained)
					if err != nil || !bytes.Equal(original, encoded) {
						t.Fatal("accepted envelope aliases caller input", err)
					}
				})
			}
		})
	}
}

func TestBootstrapEnvelopeWriterRejectsInvalidOriginalSeal(t *testing.T) {
	directory := fixtureStateDirectory(t)
	envelope := fixtureEnvelopeV2(t)
	envelope.EnvelopeSHA256 = ""
	if err := WriteBootstrapEnvelopeV2(directory, envelope); err == nil {
		t.Fatal("writer replaced missing seal")
	}
	if _, err := ReadBootstrapEnvelopeV2(directory, envelope.OperationID); err == nil {
		t.Fatal("invalid envelope persisted")
	}
}
