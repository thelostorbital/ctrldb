// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

// The store uses the SAME acquired lock and full deployment admission gate.
// It cannot acquire, renew, release or reopen ownership. The initial-policy
// controller additionally admits the exact seed estimate through the concrete
// storage/ownership factory. This store is not standalone mutation authority.
type deploymentPolicyStore struct {
	mu       sync.Mutex
	lock     *deploymentLockStore
	estimate int64
	seeds    []control.SeedObject
	created  map[string]control.ObjectDescriptor
	failed   bool
}

type deploymentPolicyWriteFailure struct{ response []byte }

func (e *deploymentPolicyWriteFailure) Error() string            { return errDeploymentPolicyInsert.Error() }
func (e *deploymentPolicyWriteFailure) Unwrap() error            { return errDeploymentPolicyInsert }
func (e *deploymentPolicyWriteFailure) OriginalResponse() []byte { return bytes.Clone(e.response) }
func (e *deploymentPolicyWriteFailure) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, e.Error())
}

func newDeploymentPolicyStore(lock *deploymentLockStore, estimate int64) (*deploymentPolicyStore, error) {
	if lock == nil {
		return nil, errDeploymentPolicyInsert
	}
	lock.mu.Lock()
	defer lock.mu.Unlock()
	s := &deploymentPolicyStore{lock: lock, estimate: estimate, created: map[string]control.ObjectDescriptor{}}
	if !s.alive() {
		return nil, errDeploymentPolicyInsert
	}
	var err error
	s.seeds, err = control.DeploymentPolicySeedObjects(lock.approval, estimate, lock.read.clock().UTC())
	if err != nil {
		return nil, errDeploymentPolicyInsert
	}
	return s, nil
}

// Policy operations are serialized by mu. The lock store mutex protects
// ownership checks and dispatch, but is released during read-only policy probes.
func (s *deploymentPolicyStore) alive() bool {
	l := s.lock
	if s.failed || l.failed || l.released || l.read == nil || l.read.clock == nil || l.owned == nil || l.owned.Record.State != control.LockStateHeld || l.owned.Record.LeaseUntil == nil || l.owned.Record.AuthorizationValidUntil == nil {
		return false
	}
	at := l.read.clock().UTC()
	return !at.Before(l.last) && l.approval.ValidAt(at) && at.Before(*l.owned.Record.LeaseUntil) && at.Before(*l.owned.Record.AuthorizationValidUntil)
}

func (s *deploymentPolicyStore) index(name control.ControlObjectName) int {
	for i, seed := range s.seeds {
		if seed.Name.String() == name.String() {
			return i
		}
	}
	return -1
}

func (s *deploymentPolicyStore) inspect(ctx context.Context) (deploymentPolicyObservation, []byte, time.Time, error) {
	fail := func() (deploymentPolicyObservation, []byte, time.Time, error) {
		s.failed = true
		return deploymentPolicyObservation{}, nil, time.Time{}, errDeploymentPolicyInsert
	}
	if ctx == nil || ctx.Err() != nil || !s.alive() {
		return fail()
	}
	l := s.lock
	// Full custody admission must finish before entering this critical section.
	// Otherwise it can starve renewal past the ownership proof deadline.
	if !l.reusesCustody(ctx, l.read.clock().UTC()) {
		return fail()
	}
	owned := cloneDeploymentLockHandle(*l.owned)
	ctx, cancel := context.WithTimeout(ctx, owned.Record.LeaseUntil.Sub(l.read.clock().UTC()))
	defer cancel()
	beforeDocument, access, receipt, until, beforeHandle, beforeExists, err := l.observeOwned(ctx)
	if err != nil || !s.alive() || !beforeExists || beforeHandle.Descriptor != owned.Descriptor || !bytes.Equal(beforeHandle.Bytes, owned.Bytes) {
		return fail()
	}
	if owned.Record.LeaseUntil.Before(until) {
		until = *owned.Record.LeaseUntil
	}
	if owned.Record.AuthorizationValidUntil.Before(until) {
		until = *owned.Record.AuthorizationValidUntil
	}
	previous := l.last
	callCtx, done := context.WithTimeout(ctx, until.Sub(previous))
	defer done()
	// These probes concern bucket/policy custody, not a particular lock
	// generation. Allow same-acquisition renewals while they run, then check
	// the exact current owned generation before any dispatch.
	read, approval, original, runtime := l.read, l.approval, l.original, l.runtime
	l.mu.Unlock()
	relocked := false
	defer func() {
		if !relocked {
			l.mu.Lock()
		}
	}()
	policyAccess, err := read.observeDeploymentPolicyAccess(callCtx, approval, original)
	checked := read.clock().UTC()
	if err != nil || callCtx.Err() != nil || checked.Before(previous) || policyAccess.observedAt.Before(previous) || !policyAccess.freshFor(approval, original, checked) {
		return fail()
	}
	if policyAccess.validUntil.Before(until) {
		until = policyAccess.validUntil
	}
	previous = checked
	callCtx, policyDone := context.WithTimeout(callCtx, until.Sub(checked))
	defer policyDone()
	state, err := read.observeDeploymentPolicySeedState(callCtx, runtime, approval, access, s.estimate)
	at := read.clock().UTC()
	if err != nil || callCtx.Err() != nil || at.Before(previous) || state.observedAt.Before(previous) || !state.freshForSeedState(approval, original, at) || !at.Before(until) || len(state.records) != 2 {
		return fail()
	}
	for _, record := range state.records {
		if original, ok := s.created[record.Name]; ok && (!record.Exists || record.Descriptor != original) {
			return fail()
		}
	}
	l.mu.Lock()
	relocked = true
	if !s.alive() || l.owned.Record.AcquisitionID != owned.Record.AcquisitionID {
		return fail()
	}
	owned = cloneDeploymentLockHandle(*l.owned)
	at = read.clock().UTC()
	if at.Before(l.last) || !at.Before(until) || !state.freshForSeedState(approval, original, at) {
		return fail()
	}
	l.last = at
	// Recheck the lock after the policy reads by reading the lock object again
	// inside the first observation's custody evidence: a second full gate here
	// held the lock store for longer than live renewals allow.
	scope := l.approval.Scope()
	fresh := func() bool {
		now := l.read.clock().UTC()
		return callCtx.Err() == nil && !now.Before(at) && now.Before(until) && access.freshFor(l.approval, l.original, now)
	}
	after, err := l.read.readDeploymentLockObject(callCtx, l.runtime, l.approval, access, commandContext{account: scope.Account, project: scope.Project, projectNumber: access.projectNumber}, l.original.Identity.Name, fresh)
	if err != nil || callCtx.Err() != nil || !s.alive() || !after.exists || after.handle.Descriptor != owned.Descriptor || !bytes.Equal(after.handle.Bytes, owned.Bytes) {
		return fail()
	}
	afterDocument, err := json.Marshal(struct {
		Schema        string
		Before, After json.RawMessage
	}{"DeploymentLockObjectV1", after.before, after.after})
	if err != nil {
		return fail()
	}
	if state.validUntil.Before(until) {
		until = state.validUntil
	}
	if !l.last.Before(until) {
		return fail()
	}
	evidence, err := json.Marshal(struct {
		Schema                             string
		Before, After, State, PolicyAccess json.RawMessage
		AdmissionBefore, AdmissionAfter    []byte
		EstimatedRunMicros                 int64
		ValidUntil                         time.Time
	}{"DeploymentPolicyStoreAdmissionV1", beforeDocument, afterDocument, state.document, policyAccess.JSON(), receipt, nil, s.estimate, until})
	final := l.read.clock().UTC()
	if err != nil || callCtx.Err() != nil || final.Before(l.last) || !final.Before(until) || !state.freshForSeedState(l.approval, l.original, final) || !s.alive() {
		return fail()
	}
	l.last = final
	return state, evidence, until, nil
}

// ReadPolicySeeds returns the verified pair from one bounded inspection.
// Both original generations are still checked before and after media reads;
// nil is explicit absence. Repeating the whole inspection for each object can
// needlessly exhaust the owner's observation window while holding lock.mu.
func (s *deploymentPolicyStore) ReadPolicySeeds(ctx context.Context) ([2]*control.StoredObject, error) {
	var objects [2]*control.StoredObject
	if s == nil {
		return objects, errDeploymentPolicyInsert
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.lock.preparePolicyCustody(ctx); err != nil {
		return objects, err
	}
	s.lock.mu.Lock()
	defer s.lock.mu.Unlock()
	state, _, _, err := s.inspect(ctx)
	if err != nil {
		return objects, err
	}
	if len(state.records) != len(objects) {
		s.failed = true
		return objects, errDeploymentPolicyInsert
	}
	for i, record := range state.records {
		if record.Name != s.seeds[i].Name.String() {
			s.failed = true
			return [2]*control.StoredObject{}, errDeploymentPolicyInsert
		}
		if record.Exists {
			objects[i] = &control.StoredObject{Descriptor: record.Descriptor, Content: bytes.Clone(record.Content)}
		}
	}
	return objects, nil
}

func (s *deploymentPolicyStore) Read(ctx context.Context, name control.ControlObjectName) (control.StoredObject, error) {
	if s == nil {
		return control.StoredObject{}, errDeploymentPolicyInsert
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lock.mu.Lock()
	defer s.lock.mu.Unlock()
	i := s.index(name)
	if i < 0 {
		s.failed = true
		return control.StoredObject{}, errDeploymentPolicyInsert
	}
	state, _, _, err := s.inspect(ctx)
	if err != nil {
		return control.StoredObject{}, err
	}
	r := state.records[i]
	if !r.Exists {
		return control.StoredObject{}, control.ErrObjectNotFound
	}
	return control.StoredObject{Descriptor: r.Descriptor, Content: bytes.Clone(r.Content)}, nil
}

func (s *deploymentPolicyStore) Create(ctx context.Context, name control.ControlObjectName, content []byte) (control.ObjectDescriptor, error) {
	if s == nil {
		return control.ObjectDescriptor{}, errDeploymentPolicyInsert
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lock.mu.Lock()
	defer s.lock.mu.Unlock()
	var response []byte
	dispatched := false
	fail := func() (control.ObjectDescriptor, error) {
		s.failed = true
		if dispatched {
			return control.ObjectDescriptor{}, &deploymentPolicyWriteFailure{bytes.Clone(response)}
		}
		return control.ObjectDescriptor{}, errDeploymentPolicyInsert
	}
	i := s.index(name)
	if i < 0 || !bytes.Equal(content, s.seeds[i].Content) {
		return fail()
	}
	state, admission, until, err := s.inspect(ctx)
	if err != nil {
		return fail()
	}
	// Before the first create BOTH records must be absent. Later creates must
	// preserve originals produced by this instance; never adopt matching content.
	for _, r := range state.records {
		if _, ours := s.created[r.Name]; !ours && r.Exists {
			return fail()
		}
	}
	if state.records[i].Exists {
		return fail()
	}
	l := s.lock
	target := sdkDeploymentPolicyInsertTarget{Approval: l.approval, EstimatedRunMicros: s.estimate, Bucket: l.original.Identity.Name, Object: name.String(), Content: bytes.Clone(content)}
	journal, err := prepareDeploymentPolicyWriteJournal(l.directory, target, l.last, until)
	if err != nil {
		return fail()
	}
	if journal.write("admission", struct {
		Schema   string
		Evidence []byte
	}{"DeploymentPolicyStoreGateV1", admission}) != nil || !s.alive() {
		return fail()
	}
	dispatched = true
	response, _, err = journal.execute(ctx, l.read.boundary, l.runtime, l.read.clock)
	if err != nil {
		return fail()
	}
	// The policy object is separate from the lock object. Its pinned readback
	// must not block a conditional lock renewal after the upload has completed.
	// Keep policy creates serialized, then require the same live acquisition
	// after reacquiring the lock-store mutex before accepting the result.
	acquisition := l.owned.Record.AcquisitionID
	read := l.read
	l.mu.Unlock()
	verified, err := func() (control.StoredObject, error) {
		defer l.mu.Lock()
		return journal.verifyReadback(ctx, read)
	}()
	checked := l.read.clock().UTC()
	if err != nil || ctx.Err() != nil || checked.Before(l.last) || !checked.Before(until) || !s.alive() || l.owned.Record.AcquisitionID != acquisition || !bytes.Equal(verified.Content, content) {
		return fail()
	}
	l.last = checked
	// The exact readback is the one check of what this run created (owner
	// decision 2026-10-13). A second full inspection here held the lock
	// store long enough at live latency to starve ownership renewals.
	if journal.write("verification", struct {
		Schema     string
		Descriptor control.ObjectDescriptor
		ValidUntil time.Time
	}{"DeploymentPolicyStoreVerifiedV2", verified.Descriptor, until}) != nil {
		return fail()
	}
	final := l.read.clock().UTC()
	if ctx.Err() != nil || final.Before(l.last) || !final.Before(until) || !s.alive() || !journal.unchanged() {
		return fail()
	}
	l.last = final
	s.created[name.String()] = verified.Descriptor
	return verified.Descriptor, nil
}
