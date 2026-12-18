// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type admissionOwnerStore struct{ calls int }

func (s *admissionOwnerStore) ElectEpochOne(context.Context, BootstrapOwnerV1) (RecordRefV1, error) {
	panic("unexpected election")
}
func (s *admissionOwnerStore) AppendHeartbeat(context.Context, BootstrapHeartbeatV1) (RecordRefV1, error) {
	s.calls++
	return RecordRefV1{}, errors.New("heartbeat should not be dispatched")
}

func TestOwnershipAdmissionRefusesAlteredLineageBeforeHeartbeat(t *testing.T) {
	docs := fixtureProtocolDocuments(t)
	for _, fault := range []string{"envelope hash", "owner hash", "workflow", "plan", "contract", "binding", "approval reference", "owner name", "expired", "before approval", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			envelope := fixtureEnvelopeV2(t)
			owner, err := ParseBootstrapOwnerV1(docs["owner"].encoded)
			if err != nil {
				t.Fatal(err)
			}
			heartbeat, err := ParseBootstrapHeartbeatV1(docs["heartbeat"].encoded)
			if err != nil {
				t.Fatal(err)
			}
			ref := heartbeat.OwnerRef
			now := fixtureNow.Add(3 * time.Minute)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "envelope hash":
				envelope.EnvelopeSHA256 = strings.Repeat("a", 64)
			case "owner hash":
				owner.RecordSHA256 = strings.Repeat("b", 64)
				ref.RecordSHA256 = owner.RecordSHA256
			case "workflow":
				owner.WorkflowID = "WF-PROVISION-01"
			case "plan":
				owner.PlanDocumentSHA256 = strings.Repeat("a", 64)
			case "contract":
				owner.ContractHash = strings.Repeat("a", 64)
			case "binding":
				owner.EnvelopeBindingSHA256 = strings.Repeat("a", 64)
			case "approval reference":
				owner.AuthorizationRef.RecordSHA256 = strings.Repeat("a", 64)
			case "owner name":
				ref.Name = strings.Replace(ref.Name, envelope.OperationID, "op-aaaaaaaaaaaaaaaa", 1)
			case "expired":
				now = envelope.Approval.ValidUntil
			case "before approval":
				now = envelope.Approval.ApprovedAt.Add(-time.Nanosecond)
			case "canceled":
				cancel()
			}
			// Re-seal semantically valid edits: self-hashes alone cannot prove lineage.
			if fault == "plan" || fault == "contract" || fault == "binding" || fault == "approval reference" {
				owner, _, err = SealBootstrapOwnerV1(owner)
				if err != nil {
					t.Fatal(err)
				}
				ref.RecordSHA256 = owner.RecordSHA256
			}
			store := &admissionOwnerStore{}
			locks, _ := NewEnvironmentLockStore(NewMemoryControlStoreWithClock(func() time.Time { return now }), envelope.Environment)
			ticker := &controllableTicker{ticks: make(chan time.Time), stopped: make(chan struct{})}
			manager, err := NewOwnershipManager(OwnershipManagerOptions{Context: ctx, Envelope: envelope, Owner: owner, OwnerRef: ref, OwnerStore: store, LockStore: locks, Clock: func() time.Time { return now }, Ticker: ticker, CLIVersion: "v0.0.0-test"})
			if manager != nil {
				_ = manager.Stop(context.Background())
			}
			if err == nil || manager != nil || store.calls != 0 {
				t.Fatal("invalid authority reached heartbeat store", fault, err, store.calls)
			}
		})
	}
}

func TestOwnershipAdmissionDetachesCallerDocuments(t *testing.T) {
	docs := fixtureProtocolDocuments(t)
	envelope := fixtureEnvelopeV2(t)
	owner, err := ParseBootstrapOwnerV1(docs["owner"].encoded)
	if err != nil {
		t.Fatal(err)
	}
	heartbeat, err := ParseBootstrapHeartbeatV1(docs["heartbeat"].encoded)
	if err != nil {
		t.Fatal(err)
	}
	options := OwnershipManagerOptions{Context: context.Background(), Envelope: envelope, Owner: owner, OwnerRef: heartbeat.OwnerRef, Clock: func() time.Time { return fixtureNow.Add(3 * time.Minute) }}
	if err := validateOwnershipAdmission(&options); err != nil {
		t.Fatal(err)
	}
	envelope.Plan[0] = '!'
	envelope.FirstJournalEntry[0] = '!'
	envelope.ExpectedObservations[0].ResourceID = "foreign"
	if options.Envelope.Plan[0] == '!' || options.Envelope.FirstJournalEntry[0] == '!' || options.Envelope.ExpectedObservations[0].ResourceID == "foreign" {
		t.Fatal("caller retained actor document aliases")
	}
}
func TestOwnershipPrelockExpiryStopsHeartbeatBeforeDispatch(t *testing.T) {
	envelope := fixtureEnvelopeV2(t)
	for _, at := range []time.Time{envelope.Approval.ApprovedAt.Add(-time.Nanosecond), envelope.Approval.ValidUntil, envelope.Approval.ValidUntil.Add(time.Second)} {
		store := &admissionOwnerStore{}
		runtime := ownershipRuntime{envelope: envelope, ownerStore: store, mode: ownershipPrelock}
		if err := runtime.onTick(context.Background(), at); !errors.Is(err, ErrEnvelopeExpired) || store.calls != 0 {
			t.Fatal("invalid approval window reached heartbeat", err, store.calls)
		}
	}
}
