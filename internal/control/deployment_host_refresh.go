// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

type deploymentHostRefresh struct {
	proof               hostoperation.ControllerOwnershipProof
	document, signature []byte
	evidence            OwnershipEvidence
	dispatched          bool
}

// IssueOwnership never creates another acquisition or key. The original claim
// acknowledgement and previous uninterrupted signed window are required. A
// pending proof must be durably dispatched and acknowledged before the next.
func (a *deploymentHostAdmission) IssueOwnership(ctx context.Context, claim, origin string, sequence uint64) ([]byte, []byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.lost || !a.recorded || a.claim == "" || claim != a.claim || origin != a.issuedEvidence.SHA256() || a.refresh != nil || sequence == 0 || sequence != a.sequence+1 || !a.clock().UTC().Before(a.until) {
		return nil, nil, a.fail()
	}
	evidence, authorizedUntil, err := a.observe(ctx, a.prepared)
	if err != nil {
		return nil, nil, err
	}
	now := a.clock().UTC()
	if !now.Before(a.until) {
		return nil, nil, a.fail()
	}
	until := evidence.ValidUntil()
	if authorizedUntil.Before(until) {
		until = authorizedUntil
	}
	if a.expires.Before(until) {
		until = a.expires
	}
	proof := hostoperation.ControllerOwnershipProof{Schema: "HostControllerOwnershipV1", ClaimSHA256: a.claim, AdmissionOwnershipSHA256: a.issuedEvidence.SHA256(), OwnershipSHA256: evidence.SHA256(), Sequence: sequence, ObservedAt: evidence.ObservedAt(), ValidUntil: until}
	document, err := json.Marshal(proof)
	if err != nil || len(document) > 4096 || !now.Before(until) {
		return nil, nil, a.fail()
	}
	signature, err := a.signCurrent(ctx, document, evidence, authorizedUntil)
	if err != nil {
		return nil, nil, err
	}
	if ctx.Err() != nil || !evidence.FreshAt(a.clock().UTC()) || !a.clock().UTC().Before(until) || !a.clock().UTC().Before(a.until) {
		return nil, nil, a.fail()
	}
	a.refresh = &deploymentHostRefresh{proof: proof, document: document, signature: signature, evidence: evidence}
	return bytes.Clone(document), bytes.Clone(signature), nil
}

func (a *deploymentHostAdmission) refreshCurrent() bool {
	now := a.clock().UTC()
	return !a.lost && a.refresh != nil && !now.Before(a.refresh.proof.ObservedAt) && now.Before(a.until) && now.Before(a.refresh.proof.ValidUntil)
}

func (a *deploymentHostAdmission) BeforeOwnership(ctx context.Context, document, signature []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.refreshCurrent() || a.refresh.dispatched || !bytes.Equal(document, a.refresh.document) || !bytes.Equal(signature, a.refresh.signature) {
		return a.fail()
	}
	evidence, authorizedUntil, err := a.observe(ctx, a.prepared)
	if err != nil {
		return err
	}
	if a.refresh.proof.ValidUntil.After(authorizedUntil) || !a.refreshCurrent() {
		return a.fail()
	}
	a.refresh.dispatched = true
	record := struct {
		Schema            string          `json:"schema"`
		IssuedOwnership   json.RawMessage `json:"issuedOwnership"`
		DispatchOwnership json.RawMessage `json:"dispatchOwnership"`
		Document          []byte          `json:"document"`
		Signature         []byte          `json:"signature"`
	}{"DeploymentHostOwnershipIntentV1", a.refresh.evidence.JSON(), evidence.JSON(), a.refresh.document, a.refresh.signature}
	if a.write(fmt.Sprintf("ownership.%020d.intent", a.refresh.proof.Sequence), record) != nil || ctx.Err() != nil || !a.refreshCurrent() {
		return a.fail()
	}
	return nil
}

// RecordOwnership preserves a valid acknowledgement even if its window expired
// while it was in flight; expiry still fences issuance and returns failure.
func (a *deploymentHostAdmission) RecordOwnership(ctx context.Context, ack hostoperation.ControllerOwnershipAcknowledgement) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.lost || a.refresh == nil || !a.refresh.dispatched || ctx == nil || ctx.Err() != nil {
		return a.fail()
	}
	sum := sha256.Sum256(a.refresh.document)
	expected := hostoperation.ControllerOwnershipAcknowledgement{Schema: "HostControllerOwnershipRecordedV1", ClaimSHA256: a.claim, Sequence: a.refresh.proof.Sequence, ProofSHA256: hex.EncodeToString(sum[:])}
	if ack != expected {
		return a.fail()
	}
	record := struct {
		Schema          string                                           `json:"schema"`
		Acknowledgement hostoperation.ControllerOwnershipAcknowledgement `json:"acknowledgement"`
	}{"DeploymentHostOwnershipResultV1", ack}
	if a.write(fmt.Sprintf("ownership.%020d.result", ack.Sequence), record) != nil || ctx.Err() != nil || !a.refreshCurrent() {
		return a.fail()
	}
	a.sequence = ack.Sequence
	a.until = a.refresh.proof.ValidUntil
	a.refresh = nil
	return nil
}
