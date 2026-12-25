// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// Held only by the original initialized host, under its mutex. A stopped step
// is never reopened, even with a different signature or a later expiry.
type escrowStepState struct {
	authority escrowAuthority
	next      int
	previous  string
	receipts  []EscrowStepReceipt
	stopped   bool
}

// EscrowStep writes at most one exact credential version. The seal performs
// final native verification under its own fresh permit and writes no version.
// Every failed invocation after step admission leaves the sequence stopped.
// Returning a partial receipt never permits retry, access, or claim release.
func (s *InitializedHost) EscrowStep(ctx context.Context, desired host.EscrowConfiguration, permit *SignedEscrowStepProtection) (receipt EscrowStepReceipt, err error) {
	if s == nil {
		return receipt, errEscrow
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	progress := s.escrowSteps
	if progress != nil {
		if progress.stopped {
			return receipt, errEscrow
		}
		// A malformed, interrupted or out-of-order next command is terminal.
		progress.stopped = true
	}
	if ctx == nil || ctx.Err() != nil || s.closed || s.escrowComplete || s.claim == nil || !s.claim.nativeKernelChecked || s.recovery == nil || s.pbm == nil || permit == nil || (progress == nil && s.escrowAttempted) {
		return receipt, errEscrow
	}
	if progress == nil {
		progress = &escrowStepState{authority: escrowAuthority{state: s, desired: desired}, stopped: true}
	}
	if !permit.matches(s.claim, desired, progress.next, progress.previous, walltime.Now()) {
		return receipt, errEscrow
	}
	s.escrowAttempted, s.escrowSteps = true, progress
	ctx, cancel := context.WithDeadline(ctx, permit.permit.Protection.ValidUntil)
	defer cancel()
	ctx, stop := context.WithTimeout(ctx, 3*time.Minute)
	defer stop()
	a := &progress.authority
	a.permit = &SignedEscrowProtection{permit: permit.permit.Protection, keySHA256: permit.keySHA256, evidence: permit.evidence}
	if a.checkLocal(ctx) != nil {
		return receipt, errEscrow
	}
	receipt = EscrowStepReceipt{Schema: "HostEscrowStepWriteV1", ClaimSHA256: s.claim.Digest(), ConfigurationSHA256: desired.SHA256(), Step: permit.permit.Step, PermitSHA256: permit.digest, PreviousReceiptSHA256: progress.previous, StartedAt: walltime.Now()}
	prefix := "host.escrow.step." + receipt.Step
	if a.recordIntent(ctx, prefix+".protection.json", json.RawMessage(permit.evidence)) != nil || a.recordIntent(ctx, prefix+".intent.json", receipt) != nil {
		return receipt, errEscrow
	}
	if receipt.Step == "seal" {
		if progress.next != 4 || len(progress.receipts) != 4 || a.check(ctx) != nil {
			return receipt, errEscrow
		}
	} else {
		client := escrowAPIClient()
		defer client.CloseIdleConnections()
		// addOne retains the full native check immediately before the single
		// POST, and records an acknowledgement even after cancellation.
		version, writeErr := a.addOne(ctx, client, desired.Secrets()[progress.next])
		if version.Version != "" {
			receipt.Version = &version
		}
		if writeErr != nil {
			_ = a.recordAcknowledgement(prefix+".failed.json", receipt)
			return receipt, errEscrow
		}
	}
	if a.checkLocal(ctx) != nil {
		_ = a.recordAcknowledgement(prefix+".failed.json", receipt)
		return receipt, errEscrow
	}
	receipt.Complete, receipt.CompletedAt = true, walltime.Now()
	raw, marshalErr := json.Marshal(receipt)
	if marshalErr != nil {
		return failedEscrowStepReceipt(receipt), errEscrow
	}
	if _, validationErr := permit.ValidateReceipt(raw, desired, true, walltime.Now()); validationErr != nil || a.recordIntent(ctx, prefix+".result.json", receipt) != nil || a.checkLocal(ctx) != nil {
		failed := failedEscrowStepReceipt(receipt)
		_ = a.recordAcknowledgement(prefix+".failed.json", failed)
		return failed, errEscrow
	}
	// Retain only independent value copies: callers receive no writable alias
	// to the chain that authorizes the next previously undispatched step.
	saved := receipt
	if receipt.Version != nil {
		version := *receipt.Version
		saved.Version = &version
	}
	progress.receipts = append(progress.receipts, saved)
	progress.previous = escrowStepReceiptDigest(saved)
	progress.next++
	progress.stopped = receipt.Step == "seal"
	s.escrowComplete = receipt.Step == "seal"
	return receipt, nil
}

func failedEscrowStepReceipt(receipt EscrowStepReceipt) EscrowStepReceipt {
	receipt.Complete, receipt.CompletedAt = false, time.Time{}
	return receipt
}
