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
// the preparation includes original numeric parent identity and route baseline.
type deploymentSubnetProvider interface {
	PrepareSubnet(context.Context, DeploymentOwnershipScope, provision.NetworkCreationRequest, string, OwnershipEvidence, DeploymentNetworkCreationEvidence) ([]byte, time.Time, error)
	InsertSubnet(context.Context, provision.NetworkCreationRequest, string, []byte) ([]byte, error)
	VerifySubnet(context.Context, provision.NetworkCreationRequest, string, []byte, []byte, time.Time, time.Time) ([]byte, error)
}

type deploymentSubnetStep struct {
	mu             sync.Mutex
	owner          *DeploymentOwnership
	parent         *deploymentNetworkStep
	prior          *deploymentSubnetStep
	parentEvidence DeploymentNetworkCreationEvidence
	scope          DeploymentOwnershipScope
	request        provision.NetworkCreationRequest
	provider       deploymentSubnetProvider
	directory      StateDirectory
	identity       os.FileInfo
	clock          func() time.Time
	consumed       bool
	records        map[string]deploymentAdmissionFile
}

func newDeploymentSubnetStep(owner *DeploymentOwnership, parent *deploymentNetworkStep, request provision.NetworkCreationRequest, directory StateDirectory, provider deploymentSubnetProvider, clock func() time.Time) (*deploymentSubnetStep, error) {
	fail := func() (*deploymentSubnetStep, error) {
		return nil, invalidBootstrapRecord("deployment subnet admission")
	}
	if owner == nil || provider == nil || clock == nil || ((request.ResourceID != "subnet" && request.ResourceID != "restore-subnet") || request.Collection != "subnetworks" || request.Region == "" || len(request.DependsOn) != 1 || request.DependsOn[0] != "network" || len(request.IndirectResources) != 1 || request.IndirectResources[0] != "provider-created subnet routes") || len(request.Body) == 0 || len(request.Body) > 16<<10 || !json.Valid(request.Body) {
		return fail()
	}
	owner.mu.Lock()
	scope, lost := owner.scope, owner.lost
	owner.mu.Unlock()
	if lost || request.Project != scope.Project {
		return fail()
	}
	parentEvidence, err := parent.creationEvidence(owner)
	if err != nil {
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
	return &deploymentSubnetStep{owner: owner, parent: parent, parentEvidence: parentEvidence, scope: scope, request: request, provider: provider, directory: directory, identity: identity, clock: clock, records: map[string]deploymentAdmissionFile{}}, nil
}
func (s *deploymentSubnetStep) checkDirectory() error {
	return s.checkDirectoryRead(newDeploymentCustodyRead())
}

func (s *deploymentSubnetStep) checkDirectoryRead(read *deploymentCustodyRead) error {
	if s.prior != nil && (s.request.ResourceID != "restore-subnet" || s.prior.owner != s.owner || s.prior.parent != s.parent || s.prior.request.ResourceID != "subnet" || len(read.subnet(s.prior)) == 0) {
		return invalidBootstrapRecord("restore subnet original primary custody changed")
	}
	parent, err := read.network(s.parent, s.owner)
	if err != nil || !bytes.Equal(parent.document, s.parentEvidence.document) {
		return invalidBootstrapRecord("subnet original network custody changed")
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
func (s *deploymentSubnetStep) write(kind string, value any) ([]byte, error) {
	if err := s.checkDirectory(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > 512<<10 {
		return nil, ErrInvalidStateFile
	}
	path := filepath.Join(s.directory.path, "deployment-subnet-"+s.scope.OperationID+"-"+s.request.ResourceID+"."+kind+".json")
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
func (s *deploymentSubnetStep) journalVacant(kinds ...string) bool {
	for _, kind := range kinds {
		path := filepath.Join(s.directory.path, "deployment-subnet-"+s.scope.OperationID+"-"+s.request.ResourceID+"."+kind+".json")
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}

// Execute consumes the local handle before validation. Any failure requires
// investigation; no retry, compensation, lock release or second insertion is
// hidden here. Partial provider bytes are returned even if persistence fails.
func (s *deploymentSubnetStep) Execute(ctx context.Context) ([]byte, error) {
	if s == nil {
		return nil, invalidBootstrapRecord("deployment subnet step unavailable")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func(raw []byte) ([]byte, error) {
		return bytes.Clone(raw), invalidBootstrapRecord("deployment subnet incomplete; preserve original evidence and investigate")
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
		preparation, authorizedUntil, revalidationErr = s.provider.PrepareSubnet(workCtx, s.scope, detachNetworkRequest(s.request), requestID, initialOwnership, s.parentEvidence)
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
	}{"DeploymentSubnetIntentV1", s.scope, s.request, requestID, dispatchedAt, authorizedUntil, ownership.JSON(), preparation, s.parentEvidence.JSON()})
	now := s.clock().UTC()
	if err != nil || ctx.Err() != nil || now.Before(dispatchedAt) || !now.Before(authorizedUntil) || !ownership.FreshAt(now) || s.checkDirectory() != nil || !s.journalVacant("result", "verification", "verified") {
		return fail(nil)
	}
	// Provider insertion includes read-only custody checks before dispatch.
	// Keep the same owner continuously observed through that work, bounded by
	// the unchanged preparation deadline rather than one older observation.
	var response []byte
	var insertErr error
	var receivedAt time.Time
	transportSucceeded := false
	currentOwnership, dispatchErr := s.owner.duringWork(ctx, authorizedUntil, func(workCtx context.Context) error {
		response, insertErr = s.provider.InsertSubnet(workCtx, detachNetworkRequest(s.request), requestID, bytes.Clone(preparation))
		response = bytes.Clone(response)
		receivedAt = s.clock().UTC()
		transportSucceeded = insertErr == nil
		return insertErr
	})
	if receivedAt.IsZero() {
		receivedAt = s.clock().UTC()
	}
	ownership = currentOwnership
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
	}{"DeploymentSubnetResultV1", requestID, response, transportSucceeded, receivedAt})
	now = s.clock().UTC()
	if err != nil || receivedAt.Before(dispatchedAt) || insertErr != nil || dispatchErr != nil || len(response) == 0 || ctx.Err() != nil || now.Before(dispatchedAt) || !now.Before(authorizedUntil) || !ownership.FreshAt(now) {
		return fail(response)
	}
	verificationStarted := s.clock().UTC()
	if verificationStarted.Before(now) || !verificationStarted.Before(authorizedUntil) || !ownership.FreshAt(verificationStarted) {
		return fail(response)
	}
	var proof []byte
	current, err := s.owner.duringWork(ctx, authorizedUntil, func(verifyCtx context.Context) error {
		var verifyErr error
		proof, verifyErr = s.provider.VerifySubnet(verifyCtx, detachNetworkRequest(s.request), requestID, bytes.Clone(preparation), bytes.Clone(response), dispatchedAt, receivedAt)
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
	}{"DeploymentSubnetVerificationAttemptV1", requestID, proof, err == nil, now})
	if journalErr != nil || err != nil || len(proof) == 0 || ctx.Err() != nil || now.Before(verificationStarted) || !now.Before(authorizedUntil) || !current.FreshAt(now) {
		return fail(response)
	}
	_, err = s.write("verified", struct {
		Schema, RequestID string
		Proof             json.RawMessage
		Ownership         json.RawMessage
	}{"DeploymentSubnetVerifiedV1", requestID, proof, current.JSON()})
	finished := s.clock().UTC()
	if err != nil || ctx.Err() != nil || finished.Before(now) || !finished.Before(authorizedUntil) || !current.FreshAt(finished) || s.checkDirectory() != nil {
		return fail(response)
	}
	return bytes.Clone(response), nil
}
