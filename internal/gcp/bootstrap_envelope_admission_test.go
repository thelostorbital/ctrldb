// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

func TestBootstrapProviderEnvelopeAdmission(t *testing.T) {
	storage, fake := testStorageClient(t)
	configuration := validHarnessConfiguration(t)
	clock := func() time.Time { return storageTestNow }
	store := control.NewMemoryControlStoreWithClock(clock)
	delegate := &lifecycleDelegate{}
	admissions := map[string]func(control.BootstrapEnvelopeV2) (control.BootstrapEnvelopeV2, error){
		"bucket": func(e control.BootstrapEnvelopeV2) (control.BootstrapEnvelopeV2, error) {
			p, err := NewBootstrapBucketPort(BootstrapBucketPortOptions{Envelope: e, Configuration: configuration, Read: &ReadClient{}, Storage: storage, Clock: clock})
			if err != nil {
				return control.BootstrapEnvelopeV2{}, err
			}
			return p.envelope, nil
		},
		"storage mutation": func(e control.BootstrapEnvelopeV2) (control.BootstrapEnvelopeV2, error) {
			p, err := NewBootstrapStorageMutationPort(BootstrapStorageMutationPortOptions{Envelope: e, Configuration: configuration, Storage: storage})
			if err != nil {
				return control.BootstrapEnvelopeV2{}, err
			}
			return p.envelope, nil
		},
		"storage lifecycle": func(e control.BootstrapEnvelopeV2) (control.BootstrapEnvelopeV2, error) {
			p, err := NewBootstrapStorageLifecyclePort(BootstrapStorageLifecyclePortOptions{Envelope: e, Configuration: configuration, Read: &ReadClient{}, Storage: storage, ControlStore: store, Delegate: delegate, Clock: clock})
			if err != nil {
				return control.BootstrapEnvelopeV2{}, err
			}
			return p.envelope, nil
		},
		"T8": func(e control.BootstrapEnvelopeV2) (control.BootstrapEnvelopeV2, error) {
			p, err := NewBootstrapT8LifecyclePort(BootstrapT8LifecyclePortOptions{Envelope: e, Configuration: configuration, Read: &ReadClient{}, Network: &NetworkClient{}, IAM: &IAMClient{}, Run: &RunClient{}, Storage: storage, ControlStore: store, Delegate: delegate, Clock: clock})
			if err != nil {
				return control.BootstrapEnvelopeV2{}, err
			}
			return p.envelope, nil
		},
		"wipe": func(e control.BootstrapEnvelopeV2) (control.BootstrapEnvelopeV2, error) {
			p, err := NewBootstrapWipeLifecyclePort(BootstrapWipeLifecyclePortOptions{Envelope: e, Configuration: configuration, Run: &RunClient{}, Storage: storage, Delegate: delegate, Clock: clock})
			if err != nil {
				return control.BootstrapEnvelopeV2{}, err
			}
			return p.envelope, nil
		},
	}
	for name, admit := range admissions {
		t.Run(name, func(t *testing.T) {
			for _, fault := range []string{"missing seal", "wrong seal", "changed time", "caller mutation"} {
				t.Run(fault, func(t *testing.T) {
					e := verifiedClaimEnvelope(t, storageFixturePlan(t))
					original, err := json.Marshal(e)
					if err != nil {
						t.Fatal(err)
					}
					switch fault {
					case "missing seal":
						e.EnvelopeSHA256 = ""
					case "wrong seal":
						e.EnvelopeSHA256 = hexRepeat("f")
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
	if len(fake.calls) != 0 {
		t.Fatal("envelope admission called provider")
	}
}
