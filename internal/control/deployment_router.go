// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

// Private until concrete provisioning approval and provider admission are wired.
// Prepare must bind the pre-generated UUID, exact reviewed body, original parent
// receipts, live preparation and cleanup custody to the approved scope. Return
// exact self-contained evidence and its earliest fixed expiry. Ownership alone
// never grants approval. Insert/Verify must validate that same evidence and UUID;
// the preparation includes both original subnets and the parent route baseline.
type deploymentRouterProvider interface {
	PrepareRouter(context.Context, DeploymentOwnershipScope, provision.NetworkCreationRequest, string, OwnershipEvidence, DeploymentPrivateNetworkEvidence) ([]byte, time.Time, error)
	InsertRouter(context.Context, provision.NetworkCreationRequest, string, []byte) ([]byte, error)
	VerifyRouter(context.Context, provision.NetworkCreationRequest, string, []byte, []byte, time.Time, time.Time) ([]byte, error)
}

type deploymentRouterStep struct {
	mu             sync.Mutex
	owner          *DeploymentOwnership
	parent         DeploymentPrivateNetworkEvidence
	parentEvidence DeploymentPrivateNetworkEvidence
	parentJSON     []byte
	scope          DeploymentOwnershipScope
	request        provision.NetworkCreationRequest
	provider       deploymentRouterProvider
	directory      StateDirectory
	identity       os.FileInfo
	clock          func() time.Time
	consumed       bool
	records        map[string]deploymentAdmissionFile
}

func newDeploymentRouterStep(owner *DeploymentOwnership, parent DeploymentPrivateNetworkEvidence, request provision.NetworkCreationRequest, directory StateDirectory, provider deploymentRouterProvider, clock func() time.Time) (*deploymentRouterStep, error) {
	fail := func() (*deploymentRouterStep, error) {
		return nil, invalidBootstrapRecord("deployment router admission")
	}
	if owner == nil || provider == nil || clock == nil || request.ResourceID != "router" || request.Collection != "routers" || request.Region == "" || len(request.DependsOn) != 3 || request.DependsOn[0] != "network" || request.DependsOn[1] != "subnet" || request.DependsOn[2] != "restore-subnet" || len(request.IndirectResources) != 2 || request.IndirectResources[0] != "nat" || request.IndirectResources[1] != "provider-allocated NAT external addresses" || len(request.Body) == 0 || len(request.Body) > 16<<10 || !json.Valid(request.Body) {
		return fail()
	}
	owner.mu.Lock()
	scope, lost := owner.scope, owner.lost
	owner.mu.Unlock()
	if lost || request.Project != scope.Project {
		return fail()
	}
	parentEvidence := parent
	if parent.owner != owner || len(parent.JSON()) == 0 {
		return fail()
	}
	if _, err := NewStateDirectory(directory.path); err != nil {
		return fail()
	}
	identity, err := os.Lstat(directory.path)
	if err != nil {
		return fail()
	}
	request = detachNetworkRequest(request)
	return &deploymentRouterStep{owner: owner, parent: parent, parentEvidence: parentEvidence, parentJSON: bytes.Clone(parent.JSON()), scope: scope, request: request, provider: provider, directory: directory, identity: identity, clock: clock, records: map[string]deploymentAdmissionFile{}}, nil
}
func (s *deploymentRouterStep) checkDirectory() error {
	if s.parent.owner != s.owner || len(s.parent.JSON()) == 0 || !bytes.Equal(s.parent.JSON(), s.parentJSON) {
		return invalidBootstrapRecord("router original network custody changed")
	}
	if _, err := NewStateDirectory(s.directory.path); err != nil {
		return err
	}
	identity, err := os.Lstat(s.directory.path)
	if err != nil || !os.SameFile(identity, s.identity) {
		return ErrInvalidStateDirectory
	}
	for path, r := range s.records {
		info, err := os.Lstat(path)
		if err != nil || !os.SameFile(info, r.identity) {
			return ErrInvalidStateFile
		}
		raw, err := readPrivateFile(path, 512<<10)
		if err != nil || !bytes.Equal(raw, r.data) {
			return ErrInvalidStateFile
		}
	}
	return nil
}
func (s *deploymentRouterStep) write(kind string, value any) ([]byte, error) {
	if err := s.checkDirectory(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > 512<<10 {
		return nil, ErrInvalidStateFile
	}
	path := filepath.Join(s.directory.path, "deployment-router-"+s.scope.OperationID+"-"+s.request.ResourceID+"."+kind+".json")
	if err := writePrivateFileExclusive(path, raw); err != nil {
		return nil, err
	}
	identity, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	s.records[path] = deploymentAdmissionFile{bytes.Clone(raw), identity}
	saved, err := readPrivateFile(path, 512<<10)
	if err != nil || !bytes.Equal(saved, raw) || s.checkDirectory() != nil {
		return nil, ErrInvalidStateFile
	}
	return raw, nil
}

// A prior result or verified record means this operation needs investigation.
// Refuse it before dispatch, since discovering a conflict only while saving the
// provider response would leave an unjournaled creation attempt.
func (s *deploymentRouterStep) journalVacant(kinds ...string) bool {
	for _, kind := range kinds {
		path := filepath.Join(s.directory.path, "deployment-router-"+s.scope.OperationID+"-"+s.request.ResourceID+"."+kind+".json")
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}

// Execute consumes the local handle before validation. Any failure requires
// investigation; no retry, compensation, lock release or second insertion is
// hidden here. Partial provider bytes are returned even if persistence fails.
func (s *deploymentRouterStep) Execute(ctx context.Context) ([]byte, error) {
	if s == nil {
		return nil, invalidBootstrapRecord("deployment router step unavailable")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func(raw []byte) ([]byte, error) {
		return bytes.Clone(raw), invalidBootstrapRecord("deployment router incomplete; preserve original evidence and investigate")
	}
	if s.consumed {
		return fail(nil)
	}
	s.consumed = true
	if ctx == nil || ctx.Err() != nil || s.checkDirectory() != nil || !s.journalVacant("intent", "result", "verification", "verified") {
		return fail(nil)
	}
	started := s.clock().UTC()
	ownership, err := s.owner.Observe(ctx)
	if err != nil {
		return fail(nil)
	}
	approvalUntil := ownership.Record().AuthorizationValidUntil
	if approvalUntil == nil {
		return fail(nil)
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return fail(nil)
	}
	nonce[6] = (nonce[6] & 15) | 64
	nonce[8] = (nonce[8] & 63) | 128
	requestID := fmt.Sprintf("%x-%x-%x-%x-%x", nonce[0:4], nonce[4:6], nonce[6:8], nonce[8:10], nonce[10:16])
	initialOwnership := ownership
	var authorizedUntil time.Time
	var preparation []byte
	ownership, err = s.owner.duringWork(ctx, *approvalUntil, func(workCtx context.Context) error {
		var revalidationErr error
		preparation, authorizedUntil, revalidationErr = s.provider.PrepareRouter(workCtx, s.scope, detachNetworkRequest(s.request), requestID, initialOwnership, s.parentEvidence)
		preparation = bytes.Clone(preparation)
		return revalidationErr
	})
	validatedAt := s.clock().UTC()
	if err != nil || len(preparation) == 0 || len(preparation) > 128<<10 || !json.Valid(preparation) || authorizedUntil.IsZero() || ctx.Err() != nil || validatedAt.Before(started) || !validatedAt.Before(authorizedUntil) || !ownership.FreshAt(validatedAt) {
		return fail(nil)
	}
	if approvalUntil.Before(authorizedUntil) {
		authorizedUntil = *approvalUntil
	}
	dispatchedAt := s.clock().UTC()
	if dispatchedAt.Before(validatedAt) || !dispatchedAt.Before(authorizedUntil) || !ownership.FreshAt(dispatchedAt) {
		return fail(nil)
	}
	_, err = s.write("intent", struct {
		Schema          string
		Scope           DeploymentOwnershipScope
		Request         provision.NetworkCreationRequest
		RequestID       string
		DispatchedAt    time.Time
		AuthorizedUntil time.Time
		Ownership       json.RawMessage
		Preparation     []byte
		ParentCreation  json.RawMessage
	}{"DeploymentRouterIntentV1", s.scope, s.request, requestID, dispatchedAt, authorizedUntil, ownership.JSON(), preparation, s.parentEvidence.JSON()})
	now := s.clock().UTC()
	if err != nil || ctx.Err() != nil || now.Before(dispatchedAt) || !now.Before(authorizedUntil) || !ownership.FreshAt(now) || s.checkDirectory() != nil || !s.journalVacant("result", "verification", "verified") {
		return fail(nil)
	}
	dispatchUntil := authorizedUntil
	if ownership.ValidUntil().Before(dispatchUntil) {
		dispatchUntil = ownership.ValidUntil()
	}
	callCtx, cancel := context.WithTimeout(ctx, dispatchUntil.Sub(now))
	response, insertErr := s.provider.InsertRouter(callCtx, detachNetworkRequest(s.request), requestID, bytes.Clone(preparation))
	insertCanceled := callCtx.Err() != nil
	cancel()
	response = bytes.Clone(response)
	receivedAt := s.clock().UTC()
	// Persist bounded original bytes even on cancellation or an ambiguous provider
	// error. Never serialize raw provider error text into operational records.
	if len(response) > 128<<10 {
		return fail(response)
	}
	_, err = s.write("result", struct {
		Schema, RequestID  string
		Response           []byte
		TransportSucceeded bool
		ReceivedAt         time.Time
	}{"DeploymentRouterResultV1", requestID, response, insertErr == nil, receivedAt})
	now = s.clock().UTC()
	if err != nil || receivedAt.Before(dispatchedAt) || insertErr != nil || insertCanceled || len(response) == 0 || ctx.Err() != nil || now.Before(dispatchedAt) || !now.Before(authorizedUntil) || !ownership.FreshAt(now) {
		return fail(response)
	}
	verificationStarted := s.clock().UTC()
	if verificationStarted.Before(now) || !verificationStarted.Before(authorizedUntil) || !ownership.FreshAt(verificationStarted) {
		return fail(response)
	}
	var proof []byte
	current, err := s.owner.duringWork(ctx, authorizedUntil, func(verifyCtx context.Context) error {
		var verifyErr error
		proof, verifyErr = s.provider.VerifyRouter(verifyCtx, detachNetworkRequest(s.request), requestID, bytes.Clone(preparation), bytes.Clone(response), dispatchedAt, receivedAt)
		proof = bytes.Clone(proof)
		return verifyErr
	})
	now = s.clock().UTC()
	if len(proof) > 128<<10 || (len(proof) != 0 && !json.Valid(proof)) {
		return fail(response)
	}
	// Preserve a completed original operation even if attachment readback fails.
	// This attempt record cannot mark verification or authorize cleanup.
	_, journalErr := s.write("verification", struct {
		Schema, RequestID string
		Evidence          []byte
		Succeeded         bool
		ObservedAt        time.Time
	}{"DeploymentRouterVerificationAttemptV1", requestID, proof, err == nil, now})
	if journalErr != nil || err != nil || len(proof) == 0 || ctx.Err() != nil || now.Before(verificationStarted) || !now.Before(authorizedUntil) || !current.FreshAt(now) {
		return fail(response)
	}
	_, err = s.write("verified", struct {
		Schema, RequestID string
		Proof             json.RawMessage
		Ownership         json.RawMessage
	}{"DeploymentRouterVerifiedV1", requestID, proof, current.JSON()})
	finished := s.clock().UTC()
	if err != nil || ctx.Err() != nil || finished.Before(now) || !finished.Before(authorizedUntil) || !current.FreshAt(finished) || s.checkDirectory() != nil {
		return fail(response)
	}
	return bytes.Clone(response), nil
}

// DeploymentRouterOptions connects the reviewed egress request to the original
// two-subnet workflow. Saved JSON cannot supply the dependency handle.
type DeploymentRouterOptions struct {
	Owner     *DeploymentOwnership
	Approval  DeploymentApproval
	Provider  deploymentRouterProvider
	Directory StateDirectory
	Clock     func() time.Time
}

// DeploymentRouterEvidence retains original local records, not cleanup authority.
type DeploymentRouterEvidence struct{ step *deploymentRouterStep }

func (e DeploymentRouterEvidence) JSON() []byte {
	if e.step == nil {
		return nil
	}
	s := e.step
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.consumed || len(s.records) != 4 || s.checkDirectory() != nil {
		return nil
	}
	records := make([]json.RawMessage, 0, 4)
	for _, kind := range []string{"intent", "result", "verification", "verified"} {
		path := filepath.Join(s.directory.path, "deployment-router-"+s.scope.OperationID+"-router."+kind+".json")
		record, ok := s.records[path]
		if !ok {
			return nil
		}
		records = append(records, bytes.Clone(record.data))
	}
	raw, err := json.Marshal(struct {
		Schema  string
		Scope   DeploymentOwnershipScope
		Records []json.RawMessage
	}{"DeploymentRouterCreationEvidenceV1", s.scope, records})
	if err != nil {
		return nil
	}
	return raw
}
func CreateDeploymentRouter(ctx context.Context, o DeploymentRouterOptions, parent DeploymentPrivateNetworkEvidence) (DeploymentRouterEvidence, []byte, error) {
	fail := func(raw []byte, err error) (DeploymentRouterEvidence, []byte, error) {
		return DeploymentRouterEvidence{}, bytes.Clone(raw), err
	}
	if o.Clock == nil || o.Owner == nil || ctx == nil || ctx.Err() != nil || !o.Approval.ValidAt(o.Clock().UTC()) || parent.owner != o.Owner {
		return fail(nil, invalidBootstrapRecord("router admission unavailable"))
	}
	o.Owner.mu.Lock()
	matched := !o.Owner.lost && o.Owner.scope == o.Approval.Scope()
	o.Owner.mu.Unlock()
	if !matched {
		return fail(nil, invalidBootstrapRecord("router approval scope"))
	}
	plan, err := provision.Parse(o.Approval.PlanJSON())
	if err != nil {
		return fail(nil, err)
	}
	requests, err := plan.NetworkRequests(o.Clock().UTC())
	if err != nil {
		return fail(nil, err)
	}
	var request provision.NetworkCreationRequest
	for _, r := range requests {
		if r.ResourceID == "router" {
			request = r
		}
	}
	step, err := newDeploymentRouterStep(o.Owner, parent, request, o.Directory, o.Provider, o.Clock)
	if err != nil {
		return fail(nil, err)
	}
	raw, err := step.Execute(ctx)
	if err != nil {
		return fail(raw, err)
	}
	result := DeploymentRouterEvidence{step}
	if len(result.JSON()) == 0 {
		return fail(raw, invalidBootstrapRecord("router completion records changed"))
	}
	return result, bytes.Clone(raw), nil
}
