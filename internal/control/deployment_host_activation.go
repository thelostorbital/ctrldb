// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// deploymentHostActivationGate renders the boot grant from original creation
// evidence and the host's public file digests, and revalidates it immediately
// before dispatch. It must answer within one ownership window.
type deploymentHostActivationGate interface {
	IssueHostActivation(context.Context, hostoperation.Request, string, hostoperation.ActivationReady, string, OwnershipEvidence) ([]byte, error)
	RevalidateHostActivation(context.Context, hostoperation.Request, OwnershipEvidence, []byte) error
}

type deploymentHostActivation struct {
	ready               *hostoperation.ActivationReady
	document, signature []byte
	dispatched, done    bool
}

func (a *deploymentHostAdmission) activationAvailable() bool {
	return !a.lost && a.recorded && a.protectionCompleted == len(hostoperation.ProtectionKinds()) && a.protection == nil && a.refresh == nil && a.backupBytesRecorded && a.activation.ready != nil && a.milestoneCurrent()
}

// recordActivationReady persists the host's public proposal. It never signs.
func (a *deploymentHostAdmission) recordActivationReady(frame hostoperation.ControllerFrame) error {
	var ready hostoperation.ActivationReady
	if a.activation.ready != nil || a.protectionCompleted != len(hostoperation.ProtectionKinds()) || !a.backupState.Complete() || !a.backupState.WindowObserved() || json.Unmarshal(frame.Document, &ready) != nil {
		return a.fail()
	}
	canonical, err := json.Marshal(ready)
	if err != nil || !bytes.Equal(canonical, frame.Document) || ready.Schema != "HostActivationReadyV1" || ready.ClaimSHA256 != a.claim || len(ready.Files) != 8 {
		return a.fail()
	}
	if a.write("activation.ready", struct {
		Schema string
		Frame  hostoperation.ControllerFrame
	}{"DeploymentHostActivationReadyV1", frame}) != nil {
		return a.fail()
	}
	a.activation.ready = &ready
	return nil
}

// IssueActivation signs one grant after PITR bytes were durably recorded. The
// completion digest binds that record, so a grant cannot outlive its evidence.
func (a *deploymentHostAdmission) IssueActivation(ctx context.Context, ready hostoperation.ActivationReady) ([]byte, []byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	gate, ok := a.gate.(deploymentHostActivationGate)
	if !ok || ctx == nil || ctx.Err() != nil || !a.activationAvailable() || a.activation.document != nil {
		return nil, nil, a.fail()
	}
	expected, _ := json.Marshal(a.activation.ready)
	actual, _ := json.Marshal(ready)
	if !bytes.Equal(expected, actual) {
		return nil, nil, a.fail()
	}
	request, err := a.protectionRequest()
	if err != nil {
		return nil, nil, err
	}
	completion, ok := a.records["host-admission-"+a.operation+".backup.pitr.bytes.json"]
	if !ok {
		return nil, nil, a.fail()
	}
	sum := sha256.Sum256(completion.data)
	evidence, authorizedUntil, err := a.observe(ctx, a.prepared)
	if err != nil {
		return nil, nil, err
	}
	document, err := gate.IssueHostActivation(ctx, request, a.claim, ready, hex.EncodeToString(sum[:]), evidence)
	if err != nil || ctx.Err() != nil || len(document) == 0 || len(document) > 16<<10 || !a.activationAvailable() {
		return nil, nil, a.fail()
	}
	document = bytes.Clone(document)
	signature, err := a.signCurrent(ctx, document, evidence, authorizedUntil)
	if err != nil {
		return nil, nil, err
	}
	grant, err := hostoperation.VerifyBootAuthorization(a.public, document, signature, a.clock().UTC())
	if err != nil || !grant.InstallableAt(a.clock().UTC()) {
		return nil, nil, a.fail()
	}
	a.activation.document, a.activation.signature = document, signature
	return bytes.Clone(document), bytes.Clone(signature), nil
}

func (a *deploymentHostAdmission) BeforeActivation(ctx context.Context, document, signature []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	gate, ok := a.gate.(deploymentHostActivationGate)
	if !ok || ctx == nil || ctx.Err() != nil || !a.activationAvailable() || a.activation.dispatched || !bytes.Equal(document, a.activation.document) || !bytes.Equal(signature, a.activation.signature) {
		return a.fail()
	}
	evidence, _, err := a.observe(ctx, a.prepared)
	if err != nil {
		return err
	}
	request, err := a.protectionRequest()
	if err != nil {
		return err
	}
	grant, verifyErr := hostoperation.VerifyBootAuthorization(a.public, document, signature, a.clock().UTC())
	if verifyErr != nil || !grant.InstallableAt(a.clock().UTC()) || gate.RevalidateHostActivation(ctx, request, evidence, bytes.Clone(document)) != nil || ctx.Err() != nil || !a.activationAvailable() {
		return a.fail()
	}
	a.activation.dispatched = true // Consume before any uncertain write; never retry.
	if a.write("activation.intent", struct {
		Schema              string
		Ownership           json.RawMessage
		Document, Signature []byte
	}{"DeploymentHostActivationIntentV1", evidence.JSON(), document, signature}) != nil || ctx.Err() != nil {
		return a.fail()
	}
	return nil
}

// recordActivationResult persists the host's self-verified installation. A
// failed report is preserved and still ends the session.
func (a *deploymentHostAdmission) recordActivationResult(frame hostoperation.ControllerFrame) error {
	var result struct {
		Schema    string                         `json:"schema"`
		Receipt   hostoperation.ActivationResult `json:"receipt"`
		Succeeded bool                           `json:"succeeded"`
	}
	if !a.activation.dispatched || a.activation.done || json.Unmarshal(frame.Document, &result) != nil {
		return a.fail()
	}
	canonical, err := json.Marshal(result)
	if err != nil || !bytes.Equal(canonical, frame.Document) || result.Schema != "HostControllerActivationResultV1" {
		return a.fail()
	}
	if a.write("activation.result", struct {
		Schema string
		Frame  hostoperation.ControllerFrame
	}{"DeploymentHostActivationResultV1", frame}) != nil || !result.Succeeded {
		return a.fail()
	}
	if !hostoperation.VerifyActivationResult(result.Receipt, a.claim, a.activation.document, a.pin(), a.clock().UTC()) {
		return a.fail()
	}
	a.activation.done = true
	return nil
}

var _ hostoperation.ControllerActivationAuthority = (*deploymentHostAdmission)(nil)

// pin is the enrolled controller public key digest bound into host automation.
func (a *deploymentHostAdmission) pin() string {
	sum := sha256.Sum256(a.public)
	return hex.EncodeToString(sum[:])
}
