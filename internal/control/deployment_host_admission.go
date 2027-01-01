// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/controllerkey"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// Kept private until the production approval/provider boundary implements all
// checks. It must freshly verify approval, credentials, exact permissions,
// original VM custody, installed release and independent enrollment readback.
// The returned deadline bounds approval and all required provider evidence.
// Matching request hashes and cloud ownership alone are never authorization.
type deploymentHostRevalidator interface {
	RevalidateHostAdmission(context.Context, []byte, OwnershipEvidence) (time.Time, error)
}

type deploymentAdmissionFile struct {
	data     []byte
	identity os.FileInfo
}
type deploymentHostAdmission struct {
	mu                                 sync.Mutex
	owner                              *DeploymentOwnership
	input                              hostoperation.ValidatedRunnerInput
	directory                          StateDirectory
	directoryIdentity                  os.FileInfo
	gate                               deploymentHostRevalidator
	clock                              func() time.Time
	public                             []byte
	sign                               func([]byte) ([]byte, error) // closure keeps signer out of formatting/serialization
	prepared, document, signature      []byte
	issuedEvidence                     OwnershipEvidence
	until                              time.Time
	expires                            time.Time
	claim                              string
	sequence                           uint64
	refresh                            *deploymentHostRefresh
	operation                          string
	issued, dispatched, recorded, lost bool
	records                            map[string]deploymentAdmissionFile
	initialized, protectionReady       bool
	// Fixed local label only; never retain provider errors or peer data here.
	admissionFailure    string
	observationFailure  string
	issueFailure        string
	container           string
	replicaSet          string
	protection          *deploymentHostProtection
	protectionCompleted int
	escrowChain         hostoperation.EscrowStepChain
	storageChain        hostoperation.PBMStorageStepChain
	storageReceipt      hostoperation.PBMStorageReceipt
	backupReceipt       hostmongo.BackupDispatchReceipt
	restoreBase         *hostoperation.RestoreRehearsalReceipt
	// recoverCatalog is what a recovery's catalogue step found in the copy, and
	// recovery its latest completed catalogue or restore.
	recoverCatalog, recovery *hostoperation.RestoreRehearsalReceipt
	restoreReceipts          []hostoperation.RestoreRehearsalReceipt
	backupState              hostoperation.BackupObservationState
	backupBytesRecorded      bool
	activation               deploymentHostActivation
}

func newDeploymentHostAdmission(owner *DeploymentOwnership, raw []byte, key crypto.Signer, directory StateDirectory, gate deploymentHostRevalidator, clock func() time.Time) (*deploymentHostAdmission, error) {
	fail := func() (*deploymentHostAdmission, error) {
		return nil, invalidBootstrapRecord("production host admission")
	}
	if owner == nil || gate == nil || clock == nil || len(raw) == 0 || len(raw) > 2<<20 {
		return fail()
	}
	public, err := controllerkey.PublicKey(key)
	if err != nil {
		return fail()
	}
	input, err := hostoperation.ParseRunnerInput(raw, clock().UTC())
	if err != nil {
		return fail()
	}
	var runner hostoperation.RunnerInput
	if json.Unmarshal(raw, &runner) != nil {
		return fail()
	}
	sum := sha256.Sum256(public)
	pin := hex.EncodeToString(sum[:])
	owner.mu.Lock()
	scope, lost := owner.scope, owner.lost
	owner.mu.Unlock()
	request := runner.Request
	if lost || request.Project != scope.Project || input.Configuration().Environment() != scope.Environment || request.OperationID != scope.OperationID || request.PlanSHA256 != scope.PlanSHA256 || request.EscrowControllerKeySHA256 != pin || request.PBMControllerKeySHA256 != pin {
		return fail()
	}
	if _, err := NewStateDirectory(directory.path); err != nil {
		return fail()
	}
	identity, err := os.Lstat(directory.path)
	if err != nil {
		return fail()
	}
	return &deploymentHostAdmission{owner: owner, input: input, directory: directory, directoryIdentity: identity, gate: gate, clock: clock, public: public, sign: func(data []byte) ([]byte, error) { return controllerkey.Sign(key, pin, data) }, operation: request.OperationID, replicaSet: request.ReplicaSet, expires: request.ExpiresAt, records: map[string]deploymentAdmissionFile{}}, nil
}
func (a *deploymentHostAdmission) fail() error {
	a.lost = true
	a.sign = nil
	return invalidBootstrapRecord("host admission incomplete; preserve records and investigate")
}

// External signing may block. A valid signature cannot revive expired evidence
// or an owner that stopped while the signer was working. Caller holds a.mu.
func (a *deploymentHostAdmission) signCurrent(ctx context.Context, document []byte, evidence OwnershipEvidence, until time.Time) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || a.lost || a.sign == nil || a.owner == nil {
		return nil, a.fail()
	}
	started := a.clock().UTC()
	signature, err := a.sign(document)
	if err != nil {
		return nil, a.fail()
	}
	b := a.owner
	b.mu.Lock()
	active := !b.lost && b.manager != nil && b.manager.done != nil
	if active {
		select {
		case <-b.manager.done:
			active = false
		default:
		}
	}
	b.mu.Unlock()
	now := a.clock().UTC()
	if !active || ctx.Err() != nil || now.Before(started) || !now.Before(until) ||
		!now.Before(a.expires) || !evidence.FreshAt(now) || !b.windowFresh() {
		return nil, a.fail()
	}
	return signature, nil
}

func (a *deploymentHostAdmission) checkRecords() error {
	if _, err := NewStateDirectory(a.directory.path); err != nil {
		return err
	}
	identity, err := os.Lstat(a.directory.path)
	if err != nil || !os.SameFile(identity, a.directoryIdentity) {
		return ErrInvalidStateDirectory
	}
	for name, r := range a.records {
		path := filepath.Join(a.directory.path, name)
		identity, err := os.Lstat(path)
		if err != nil || !os.SameFile(identity, r.identity) {
			return ErrInvalidStateFile
		}
		data, err := readPrivateFile(path, 128<<10)
		if err != nil || !bytes.Equal(data, r.data) {
			return ErrInvalidStateFile
		}
	}
	return nil
}
func (a *deploymentHostAdmission) observe(ctx context.Context, prepared []byte) (OwnershipEvidence, time.Time, error) {
	evidence, until, reason, err := a.observeAdmission(ctx, prepared)
	if err != nil && a.observationFailure == "" {
		a.observationFailure = reason
	}
	return evidence, until, err
}

func (a *deploymentHostAdmission) observeAdmission(ctx context.Context, prepared []byte) (OwnershipEvidence, time.Time, string, error) {
	if ctx == nil || ctx.Err() != nil || a.lost || a.checkRecords() != nil {
		return OwnershipEvidence{}, time.Time{}, "observation-state", a.fail()
	}
	evidence, err := a.owner.Observe(ctx)
	if err != nil {
		return OwnershipEvidence{}, time.Time{}, "ownership-observation", a.fail()
	}
	until, err := a.gate.RevalidateHostAdmission(ctx, bytes.Clone(prepared), evidence)
	now := a.clock().UTC()
	if err != nil {
		return OwnershipEvidence{}, time.Time{}, "provider-revalidation", a.fail()
	}
	if until.IsZero() || !now.Before(until) {
		return OwnershipEvidence{}, time.Time{}, "provider-expiry", a.fail()
	}
	if ctx.Err() != nil {
		return OwnershipEvidence{}, time.Time{}, "observation-canceled", a.fail()
	}
	if !evidence.FreshAt(now) {
		return OwnershipEvidence{}, time.Time{}, "ownership-expiry", a.fail()
	}
	if a.checkRecords() != nil {
		return OwnershipEvidence{}, time.Time{}, "record-integrity", a.fail()
	}
	return evidence, until, "", nil
}
func (a *deploymentHostAdmission) IssueAdmission(ctx context.Context, prepared []byte) (document, signature []byte, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	stage := "issuer-state"
	defer func() {
		if err != nil && a.admissionFailure == "" {
			a.admissionFailure = stage
		}
	}()
	if a.lost || a.issued || len(prepared) == 0 || len(prepared) > 16<<10 {
		return nil, nil, a.fail()
	}
	prepared = bytes.Clone(prepared)
	stage = "prepared-input"
	p, err := a.input.VerifyPreparedInitialization(prepared, a.clock().UTC())
	if err != nil {
		return nil, nil, a.fail()
	}
	evidence, authorizedUntil, reason, err := a.observeAdmission(ctx, prepared)
	if err != nil {
		stage = reason
		return nil, nil, err
	}
	until := evidence.ValidUntil()
	if authorizedUntil.Before(until) {
		until = authorizedUntil
	}
	if p.Request.ExpiresAt.Before(until) {
		until = p.Request.ExpiresAt
	}
	admission := hostoperation.InitializationAdmission{Schema: "HostInitializationAdmissionV1", Request: p.Request, OwnershipSHA256: evidence.SHA256(), ObservedAt: evidence.ObservedAt(), ValidUntil: until}
	stage = "admission-document"
	document, err = json.Marshal(admission)
	if err != nil {
		return nil, nil, a.fail()
	}
	stage = "current-signature"
	signature, err = a.signCurrent(ctx, document, evidence, until)
	if err != nil {
		return nil, nil, err
	}
	stage = "signed-admission"
	if _, err := hostoperation.VerifyAdmission(a.public, document, signature, a.clock().UTC()); err != nil || ctx.Err() != nil {
		return nil, nil, a.fail()
	}
	a.issued = true
	a.prepared = bytes.Clone(prepared)
	a.document = document
	a.signature = signature
	a.issuedEvidence = evidence
	a.until = until
	return bytes.Clone(document), bytes.Clone(signature), nil
}
func (a *deploymentHostAdmission) write(kind string, value any) error {
	if a.checkRecords() != nil {
		return a.fail()
	}
	name := "host-admission-" + a.operation + "." + kind + ".json"
	data, err := json.Marshal(value)
	if err != nil || len(data) > 128<<10 {
		return a.fail()
	}
	path := filepath.Join(a.directory.path, name)
	if writePrivateFileExclusive(path, data) != nil {
		return a.fail()
	}
	identity, err := os.Lstat(path)
	if err != nil {
		return a.fail()
	}
	a.records[name] = deploymentAdmissionFile{bytes.Clone(data), identity}
	if a.checkRecords() != nil {
		return a.fail()
	}
	return nil
}
func (a *deploymentHostAdmission) BeforeDispatch(ctx context.Context, prepared, document, signature []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.lost || !a.issued || a.dispatched || !bytes.Equal(prepared, a.prepared) || !bytes.Equal(document, a.document) || !bytes.Equal(signature, a.signature) || !a.clock().UTC().Before(a.until) {
		return a.fail()
	}
	evidence, authorizedUntil, err := a.observe(ctx, prepared)
	if err != nil {
		return err
	}
	if a.until.After(authorizedUntil) || !a.clock().UTC().Before(a.until) {
		return a.fail()
	}
	a.dispatched = true
	record := struct {
		Schema            string          `json:"schema"`
		Prepared          []byte          `json:"prepared"`
		IssuedOwnership   json.RawMessage `json:"issuedOwnership"`
		DispatchOwnership json.RawMessage `json:"dispatchOwnership"`
		Document          []byte          `json:"document"`
		Signature         []byte          `json:"signature"`
	}{"DeploymentHostAdmissionIntentV1", a.prepared, a.issuedEvidence.JSON(), evidence.JSON(), a.document, a.signature}
	if a.write("intent", record) != nil || ctx.Err() != nil || !a.clock().UTC().Before(a.until) {
		return a.fail()
	}
	return nil
}
func (a *deploymentHostAdmission) RecordClaim(ctx context.Context, ack hostoperation.ControllerClaimAcknowledgement) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.lost || !a.dispatched || a.recorded || ctx == nil || ctx.Err() != nil || ack.Schema != "HostControllerClaimV1" || !sha256Pattern.MatchString(ack.ClaimSHA256) {
		return a.fail()
	}
	a.recorded = true
	sum := sha256.Sum256(a.document)
	record := struct {
		Schema          string                                       `json:"schema"`
		AdmissionSHA256 string                                       `json:"admissionSHA256"`
		Acknowledgement hostoperation.ControllerClaimAcknowledgement `json:"acknowledgement"`
	}{"DeploymentHostAdmissionResultV1", hex.EncodeToString(sum[:]), ack}
	if a.write("result", record) != nil || ctx.Err() != nil || !a.clock().UTC().Before(a.until) {
		return a.fail()
	}
	a.claim = ack.ClaimSHA256
	return nil
}

var _ hostoperation.AdmissionExchangeAuthority = (*deploymentHostAdmission)(nil)
