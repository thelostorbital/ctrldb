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

type deniedDiagnosticGate struct{}

func (deniedDiagnosticGate) RevalidateHostAdmission(context.Context, []byte, OwnershipEvidence) (time.Time, error) {
	return time.Time{}, errors.New("sensitive-provider-payload")
}

func TestAdmissionFailureDiagnosticsKeepChecksAndDiscardSensitiveErrors(t *testing.T) {
	for _, name := range []string{"prepared-input", "observation-state", "ownership-observation", "provider-revalidation", "provider-expiry", "observation-canceled", "ownership-expiry", "record-integrity", "current-signature", "signed-admission"} {
		t.Run(name, func(t *testing.T) {
			a, prepared, _, gate, clock := deploymentAdmissionFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch name {
			case "prepared-input":
				prepared = []byte("sensitive-peer-payload")
			case "observation-state":
				cancel()
			case "ownership-observation":
				a.owner.mu.Lock()
				a.owner.lost = true
				a.owner.mu.Unlock()
			case "provider-revalidation":
				a.gate = deniedDiagnosticGate{}
			case "provider-expiry":
				until := clock.Now()
				gate.deadline = &until
			case "observation-canceled":
				gate.hook = cancel
			case "ownership-expiry":
				until := clock.Now().Add(10 * time.Minute)
				gate.deadline = &until
				gate.hook = func() { clock.Advance(OwnershipEvidenceValidity) }
			case "record-integrity":
				gate.hook = func() { a.records["changed"] = deploymentAdmissionFile{} }
			case "current-signature":
				a.sign = func([]byte) ([]byte, error) { return nil, errors.New("sensitive-signer-payload") }
			case "signed-admission":
				a.sign = func([]byte) ([]byte, error) { return make([]byte, 64), nil }
			}
			document, signature, err := a.IssueAdmission(ctx, prepared)
			if err == nil || document != nil || signature != nil || !a.lost || a.issued || a.dispatched || a.recorded {
				t.Fatal("failed check issued authority or dispatched work")
			}
			if a.admissionFailure != name || strings.Contains(err.Error(), "sensitive-") {
				t.Fatalf("unexpected safe diagnostic: %q, %v", a.admissionFailure, err)
			}
			// A later refused call cannot overwrite the original failure or issue authority.
			if _, _, err := a.IssueAdmission(context.Background(), prepared); err == nil || a.admissionFailure != name {
				t.Fatal("retry lost the original diagnostic or accepted poisoned authority")
			}
		})
	}
}

func TestSuccessfulAdmissionHasNoFailureDiagnostic(t *testing.T) {
	a, prepared, _, _, _ := deploymentAdmissionFixture(t)
	if _, _, err := a.IssueAdmission(context.Background(), prepared); err != nil || a.admissionFailure != "" {
		t.Fatal("valid authority failed or acquired a failure diagnostic", err)
	}
}

func TestOwnershipObservationFailurePreservesFirstReasonAndRejectsReissue(t *testing.T) {
	a, _, _, _ := admittedDeployment(t)
	a.gate = deniedDiagnosticGate{}
	document, signature, err := a.IssueOwnership(context.Background(), a.claim, a.issuedEvidence.SHA256(), 1)
	if err == nil || document != nil || signature != nil || !a.lost || a.refresh != nil || a.sequence != 0 {
		t.Fatal("failed provider observation issued ownership")
	}
	if a.observationFailure != "provider-revalidation" || strings.Contains(err.Error(), "sensitive-") || a.admissionFailure != "" {
		t.Fatal("unsafe or misattributed observation diagnostic")
	}
	if _, _, err := a.IssueOwnership(context.Background(), a.claim, a.issuedEvidence.SHA256(), 1); err == nil || a.observationFailure != "provider-revalidation" {
		t.Fatal("failed ownership resumed or lost its first diagnostic")
	}
}
