// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestEscrowStepPublicGateRefusesIncompleteNativeState(t *testing.T) {
	c, desired, pub, key, base, now := escrowPermitFixture(t)
	p := EscrowStepProtectionPermit{Schema: "HostEscrowStepProtectionV1", Protection: base, Step: "root", Parent: desired.Secrets()[0].Name}
	raw, _ := json.Marshal(p)
	permit, err := VerifyEscrowStepPermit(pub, raw, ed25519.Sign(key, raw), now)
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadDir(c.root.Name())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []*InitializedHost{nil, {}, {closed: true}, {claim: c}, {claim: c, escrowAttempted: true}, {claim: c, escrowComplete: true}} {
		r, err := s.EscrowStep(context.Background(), desired, permit)
		if err == nil || r.Complete || r.Version != nil {
			t.Fatal("incomplete native stack admitted a credential write")
		}
	}
	after, err := os.ReadDir(c.root.Name())
	if err != nil || len(before) != len(after) {
		t.Fatal("refused admission wrote host records")
	}
}

func TestEscrowStepRejectedNextCommandPermanentlyStopsSequence(t *testing.T) {
	for _, fault := range []string{"replay", "skip", "predecessor", "canceled", "nil context", "missing permit"} {
		t.Run(fault, func(t *testing.T) {
			c, desired, pub, key, base, now := escrowPermitFixture(t)
			previous := strings.Repeat("a", 64)
			p := EscrowStepProtectionPermit{Schema: "HostEscrowStepProtectionV1", Protection: base, Step: "pbm", Parent: desired.Secrets()[1].Name, PreviousReceiptSHA256: previous}
			raw, _ := json.Marshal(p)
			correct, err := VerifyEscrowStepPermit(pub, raw, ed25519.Sign(key, raw), now)
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "replay":
				p.Step, p.Parent, p.PreviousReceiptSHA256 = "root", desired.Secrets()[0].Name, ""
			case "skip":
				p.Step, p.Parent = "keyfile", desired.Secrets()[2].Name
			case "predecessor":
				p.PreviousReceiptSHA256 = strings.Repeat("b", 64)
			}
			raw, _ = json.Marshal(p)
			permit, err := VerifyEscrowStepPermit(pub, raw, ed25519.Sign(key, raw), now)
			if err != nil {
				t.Fatal(err)
			}
			// These sentinel handles cannot perform native work. The protocol
			// rejection must occur before any local record or provider request.
			c.nativeKernelChecked = true
			progress := &escrowStepState{next: 1, previous: previous}
			s := &InitializedHost{claim: c, recovery: &StagedInputs{}, pbm: &StartedPBM{}, escrowAttempted: true, escrowSteps: progress}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			if fault == "nil context" {
				ctx = nil
			}
			if fault == "missing permit" {
				permit = nil
			}
			before, err := os.ReadDir(c.root.Name())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.EscrowStep(ctx, desired, permit); err == nil || !progress.stopped || progress.next != 1 || s.escrowComplete {
				t.Fatal("failed command did not permanently stop its original sequence")
			}
			if _, err := s.EscrowStep(context.Background(), desired, correct); err == nil || !progress.stopped || progress.next != 1 {
				t.Fatal("a fresh valid command resumed the stopped sequence")
			}
			after, err := os.ReadDir(c.root.Name())
			if err != nil || len(after) != len(before) {
				t.Fatal("rejected sequence wrote local records")
			}
		})
	}
}
