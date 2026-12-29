// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
)

// Kept private until the production approval boundary can call it. A lock
// record's self-hash proves integrity, never approval. The caller must first
// validate the production envelope, credential and exact lock-write permission.
// OwnershipEvidence issued by the resulting actor still grants no host dispatch.
type deploymentOwnershipOptions struct {
	Context   context.Context
	Directory StateDirectory
	Record    LockRecordV2
	Store     EnvironmentLockStore
	Clock     func() time.Time
	Ticker    OwnershipTicker
	// Admission bounds initial provider reads/writes; consent bounds the actor.
	AdmissionValidUntil time.Time
}

// Optional provider preparation for a NEW acquisition only. The provider may
// perform slow admission before immutable write timestamps are chosen. It must
// bind one use to this exact draft/predecessor, permitting only acquisition,
// heartbeat and lease timestamps plus their self-hash to change. All original
// approval/evidence deadlines remain fixed; this grants no renewal or takeover.
type deploymentAcquisitionPreparer interface {
	PrepareAcquisition(context.Context, uint64, LockRecordV2) error
}

// acquireDeploymentOwnership can start a NEW ownership actor only through a
// conditional provider write. It cannot adopt a saved handle, renew an expired
// holder, or impersonate the disposable harness's bootstrap owner. Any failure
// after the durable intent leaves the attempt visible for investigation.
func acquireDeploymentOwnership(o deploymentOwnershipOptions) (*OwnershipManager, error) {
	stage := "options"
	fail := func() (*OwnershipManager, error) {
		return nil, invalidBootstrapRecord("deployment ownership acquisition " + stage + "; preserve intent and investigate")
	}
	if o.Context == nil || o.Context.Err() != nil || o.Clock == nil || o.Store == nil {
		return fail()
	}
	if _, err := NewStateDirectory(o.Directory.path); err != nil {
		return fail()
	}
	encoded, err := json.Marshal(o.Record)
	if err != nil {
		return fail()
	}
	record, err := ParseLockRecordV2(encoded)
	if err != nil || !domain.DeploymentWorkflowID(record.WorkflowID) || record.State != LockStateHeld || record.Client.HeartbeatSequence != 1 || !record.AcquiredAt.Equal(*record.HeartbeatAt) {
		return fail()
	}
	// Never reuse a supplied acquisition identity, including one copied from a
	// completed operation. Scope/approval hashes remain unchanged.
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return fail()
	}
	record.AcquisitionID = hex.EncodeToString(nonce)
	record, _, err = SealLockRecordV2(record)
	if err != nil {
		return fail()
	}
	started := o.Clock().UTC()
	admissionUntil := o.AdmissionValidUntil
	if admissionUntil.IsZero() || record.AuthorizationValidUntil.Before(admissionUntil) {
		admissionUntil = *record.AuthorizationValidUntil
	}
	if !started.Before(admissionUntil) {
		return fail()
	}
	admissionCtx, cancelAdmission := context.WithTimeout(o.Context, admissionUntil.Sub(started))
	defer cancelAdmission()
	previousTime := started
	prepared := false
	fresh := func() bool {
		now := o.Clock().UTC()
		valid := admissionCtx.Err() == nil && now.Before(admissionUntil) && !now.Before(previousTime) && !now.Before(*record.AcquiredAt) && (!prepared || now.Sub(*record.AcquiredAt) < ownershipEvidenceLifetime) && now.Before(*record.LeaseUntil) && now.Before(*record.AuthorizationValidUntil)
		previousTime = now
		return valid
	}
	if !fresh() || previousTime.Sub(*record.AcquiredAt) >= ownershipEvidenceLifetime {
		return fail()
	}
	stage = "predecessor observation"
	previous, readErr := o.Store.ReadExact(admissionCtx)
	absent := errors.Is(readErr, ErrObjectNotFound)
	if !absent {
		if readErr != nil || !validDeploymentLockHandle(previous) || previous.Record.State != LockStateReleased || previous.Record.Project != record.Project || previous.Record.Environment != record.Environment {
			return fail()
		}
	}
	if !fresh() {
		return fail()
	}
	stage = "provider preparation"
	if preparer, ok := o.Store.(deploymentAcquisitionPreparer); ok {
		draft := record
		draft.AcquiredAt = timePointer(previousTime)
		draft.HeartbeatAt = timePointer(previousTime)
		draft.LeaseUntil = timePointer(previousTime.Add(EnvironmentLockLease))
		_, draftBytes, draftErr := SealLockRecordV2(draft)
		if draftErr != nil {
			return fail()
		}
		draft, err = ParseLockRecordV2(draftBytes)
		if err != nil {
			return fail()
		}
		generation := uint64(0)
		if !absent {
			generation = previous.Descriptor.Generation
		}
		if preparer.PrepareAcquisition(admissionCtx, generation, draft) != nil || !fresh() {
			return fail()
		}
	}
	// Discovery has not acquired anything. Timestamp the NEW acquisition only
	// after that bounded read, before recording its exact immutable intent.
	// Approval/admission deadlines stay fixed; stale input was rejected above.
	// Once prepared, the write and its readback must finish within one
	// ownership evidence validity of the acquisition timestamp.
	record.AcquiredAt = timePointer(previousTime)
	record.HeartbeatAt = timePointer(previousTime)
	record.LeaseUntil = timePointer(previousTime.Add(EnvironmentLockLease))
	record, encoded, err = SealLockRecordV2(record)
	if err != nil {
		return fail()
	}
	prepared = true
	stage = "durable intent"
	intent, err := json.Marshal(struct {
		Schema   string                 `json:"schema"`
		Record   json.RawMessage        `json:"record"`
		Previous *BootstrapLockHandleV2 `json:"previous,omitempty"`
	}{"DeploymentOwnershipIntentV1", encoded, func() *BootstrapLockHandleV2 {
		if absent {
			return nil
		}
		v := detachOwnershipHandle(previous)
		return &v
	}()})
	if err != nil {
		return fail()
	}
	path := filepath.Join(o.Directory.path, "deployment-ownership-"+record.OperationID+".json")
	if writePrivateFileExclusive(path, intent) != nil {
		return fail()
	}
	persisted, err := readPrivateFile(path, 128<<10)
	if err != nil || !bytes.Equal(persisted, intent) || !fresh() {
		return fail()
	}
	stage = "conditional write"
	var acquired BootstrapLockHandleV2
	if absent {
		acquired, err = o.Store.CreateHeld(admissionCtx, record)
	} else {
		acquired, err = o.Store.CompareAndSwap(admissionCtx, previous.Descriptor.Generation, record)
	}
	if err != nil {
		_, safe := fail()
		return nil, preserveDeploymentResponse(safe, err)
	}
	stage = "write verification"
	if !fresh() || !validDeploymentLockHandle(acquired) || !bytes.Equal(acquired.Bytes, encoded) || (!absent && acquired.Descriptor.Generation == previous.Descriptor.Generation) {
		return fail()
	}
	stage = "provider readback"
	observed, err := o.Store.ReadExact(admissionCtx)
	if err != nil || !fresh() || !validDeploymentLockHandle(observed) || observed.Descriptor != acquired.Descriptor || !bytes.Equal(observed.Bytes, acquired.Bytes) {
		return fail()
	}
	// Record exact creation/readback evidence before starting renewals. A failed
	// result write never releases or re-acquires the remote lock.
	stage = "durable result"
	result, err := json.Marshal(struct {
		Schema string                `json:"schema"`
		Handle BootstrapLockHandleV2 `json:"handle"`
	}{"DeploymentOwnershipAcquiredV1", acquired})
	if err != nil || writePrivateFileExclusive(filepath.Join(o.Directory.path, "deployment-owned-"+record.OperationID+".json"), result) != nil || !fresh() {
		return fail()
	}
	if o.Ticker == nil {
		o.Ticker = realManagerTicker{ticker: time.NewTicker(BootstrapHeartbeatInterval)}
	}
	manager := &OwnershipManager{clock: o.Clock, requests: make(chan ownershipRequest), done: make(chan struct{})}
	runtime := &ownershipRuntime{lockStore: o.Store, clock: o.Clock, ticker: o.Ticker, cliVersion: record.CLIVersion, mode: ownershipLockV2, lock: detachOwnershipHandle(acquired), verified: manager.notifyVerified}
	go manager.run(o.Context, runtime)
	return manager, nil
}

func validDeploymentLockHandle(h BootstrapLockHandleV2) bool {
	parsed, err := ParseLockRecordV2(h.Bytes)
	if err != nil || parsed.RecordSHA256 != h.SHA256 || !validDescriptor(h.Descriptor) || !h.Descriptor.ObjectDescriptor().MatchesContent(h.Bytes) {
		return false
	}
	encoded, err := json.Marshal(h.Record)
	return err == nil && bytes.Equal(encoded, h.Bytes)
}
