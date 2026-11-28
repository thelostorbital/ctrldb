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
	"slices"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

// Private until the concrete provisioning approval/provider boundary is wired.
// Revalidate must independently bind the request to the approved production
// plan and prove current credentials, exact permissions, absence, reviewed
// ownership metadata and cleanup custody, including the automatic default
// route. Ownership alone is never authorization.
// The returned deadline is the earliest expiry of approval and all required
// provider evidence; it must never be extended by journaling or lease renewal.
// Insert sends exactly once; Verify uses its original response, never a listing.
type deploymentNetworkProvider interface {
	RevalidateNetwork(context.Context, DeploymentOwnershipScope, provision.NetworkCreationRequest, string, OwnershipEvidence) ([]byte, time.Time, error)
	InsertNetwork(context.Context, provision.NetworkCreationRequest, string, []byte) ([]byte, error)
	VerifyNetwork(context.Context, provision.NetworkCreationRequest, string, []byte, []byte, time.Time, time.Time) ([]byte, error)
}

type deploymentNetworkStep struct {
	mu        sync.Mutex
	owner     *DeploymentOwnership
	scope     DeploymentOwnershipScope
	request   provision.NetworkCreationRequest
	provider  deploymentNetworkProvider
	directory StateDirectory
	identity  os.FileInfo
	clock     func() time.Time
	consumed  bool
	completed bool
	records   map[string]deploymentAdmissionFile
}

func newDeploymentNetworkStep(owner *DeploymentOwnership, request provision.NetworkCreationRequest, directory StateDirectory, provider deploymentNetworkProvider, clock func() time.Time) (*deploymentNetworkStep, error) {
	fail := func() (*deploymentNetworkStep, error) {
		return nil, invalidBootstrapRecord("deployment network admission")
	}
	if owner == nil || provider == nil || clock == nil || (request.ResourceID != "network" || request.Collection != "networks" || request.Region != "" || len(request.DependsOn) != 0 || len(request.IndirectResources) != 1 || request.IndirectResources[0] != "provider-created default routes") || len(request.Body) == 0 || len(request.Body) > 16<<10 || !json.Valid(request.Body) {
		return fail()
	}
	owner.mu.Lock()
	scope, lost := owner.scope, owner.lost
	owner.mu.Unlock()
	if lost || request.Project != scope.Project {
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
	return &deploymentNetworkStep{owner: owner, scope: scope, request: request, provider: provider, directory: directory, identity: identity, clock: clock, records: map[string]deploymentAdmissionFile{}}, nil
}
func detachNetworkRequest(r provision.NetworkCreationRequest) provision.NetworkCreationRequest {
	r.Body = bytes.Clone(r.Body)
	r.DependsOn = slices.Clone(r.DependsOn)
	r.IndirectResources = slices.Clone(r.IndirectResources)
	return r
}
func (s *deploymentNetworkStep) checkDirectory() error {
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
func (s *deploymentNetworkStep) write(kind string, value any) ([]byte, error) {
	if err := s.checkDirectory(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > 512<<10 {
		return nil, ErrInvalidStateFile
	}
	path := filepath.Join(s.directory.path, "deployment-network-"+s.scope.OperationID+"-"+s.request.ResourceID+"."+kind+".json")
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

// Refuse leftover result or verification records before dispatch. A late conflict
// would prevent durable recording of an already submitted provider operation.
func (s *deploymentNetworkStep) journalVacant(kinds ...string) bool {
	for _, kind := range kinds {
		path := filepath.Join(s.directory.path, "deployment-network-"+s.scope.OperationID+"-"+s.request.ResourceID+"."+kind+".json")
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}

// Execute consumes the local handle before validation. Any failure requires
// investigation; no retry, compensation, lock release or second insertion is
// hidden here. Partial provider bytes are returned even if persistence fails.
func (s *deploymentNetworkStep) Execute(ctx context.Context) ([]byte, error) {
	if s == nil {
		return nil, invalidBootstrapRecord("deployment network step unavailable")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func(raw []byte) ([]byte, error) {
		return bytes.Clone(raw), invalidBootstrapRecord("deployment network incomplete; preserve original evidence and investigate")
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
		preparation, authorizedUntil, revalidationErr = s.provider.RevalidateNetwork(workCtx, s.scope, detachNetworkRequest(s.request), requestID, initialOwnership)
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
	}{"DeploymentNetworkIntentV1", s.scope, s.request, requestID, dispatchedAt, authorizedUntil, ownership.JSON(), preparation})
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
		response, insertErr = s.provider.InsertNetwork(workCtx, detachNetworkRequest(s.request), requestID, bytes.Clone(preparation))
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
	}{"DeploymentNetworkResultV1", requestID, response, transportSucceeded, receivedAt})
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
		proof, verifyErr = s.provider.VerifyNetwork(verifyCtx, detachNetworkRequest(s.request), requestID, bytes.Clone(preparation), bytes.Clone(response), dispatchedAt, receivedAt)
		proof = bytes.Clone(proof)
		return verifyErr
	})
	now = s.clock().UTC()
	if len(proof) > 128<<10 || (len(proof) != 0 && !json.Valid(proof)) {
		return fail(response)
	}
	// A DONE operation can be observed before a later route read fails. Keep
	// bounded partial evidence even when verification fails; it cannot mark the
	// step verified or authorize cleanup.
	_, journalErr := s.write("verification", struct {
		Schema, RequestID string
		Evidence          []byte
		Succeeded         bool
		ObservedAt        time.Time
	}{"DeploymentNetworkVerificationAttemptV1", requestID, proof, err == nil, now})
	if journalErr != nil || err != nil || len(proof) == 0 || ctx.Err() != nil || now.Before(verificationStarted) || !now.Before(authorizedUntil) || !current.FreshAt(now) {
		return fail(response)
	}
	_, err = s.write("verified", struct {
		Schema, RequestID string
		Proof             json.RawMessage
		Ownership         json.RawMessage
	}{"DeploymentNetworkVerifiedV1", requestID, proof, current.JSON()})
	finished := s.clock().UTC()
	if err != nil || ctx.Err() != nil || finished.Before(now) || !finished.Before(authorizedUntil) || !current.FreshAt(finished) || s.checkDirectory() != nil {
		return fail(response)
	}
	s.completed = true
	return bytes.Clone(response), nil
}

// DeploymentNetworkCreationEvidence preserves the exact original journal for
// a dependent step. It cannot be reconstructed from saved bytes. The provider
// must still validate its contents against the approved plan and freshly read
// the original numeric network and routes; this is not deletion authority.
type DeploymentNetworkCreationEvidence struct{ document []byte }

func (e DeploymentNetworkCreationEvidence) JSON() []byte { return bytes.Clone(e.document) }

func (s *deploymentNetworkStep) creationEvidence(owner *DeploymentOwnership) (DeploymentNetworkCreationEvidence, error) {
	return newDeploymentCustodyRead().network(s, owner)
}

func (s *deploymentNetworkStep) custodyEvidence(owner *DeploymentOwnership) (DeploymentNetworkCreationEvidence, error) {
	if s == nil {
		return DeploymentNetworkCreationEvidence{}, invalidBootstrapRecord("network creation unavailable")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if owner == nil || owner != s.owner || !s.completed || len(s.records) != 4 || s.checkDirectory() != nil {
		return DeploymentNetworkCreationEvidence{}, invalidBootstrapRecord("network creation custody changed")
	}
	parts := make([]json.RawMessage, 0, 4)
	for _, kind := range []string{"intent", "result", "verification", "verified"} {
		path := filepath.Join(s.directory.path, "deployment-network-"+s.scope.OperationID+"-network."+kind+".json")
		record, ok := s.records[path]
		if !ok {
			return DeploymentNetworkCreationEvidence{}, invalidBootstrapRecord("network creation record missing")
		}
		parts = append(parts, bytes.Clone(record.data))
	}
	raw, err := json.Marshal(struct {
		Schema                                 string
		Scope                                  DeploymentOwnershipScope
		Intent, Result, Verification, Verified json.RawMessage
	}{"DeploymentNetworkCreationEvidenceV1", s.scope, parts[0], parts[1], parts[2], parts[3]})
	if err != nil || len(raw) > 2<<20 {
		return DeploymentNetworkCreationEvidence{}, invalidBootstrapRecord("network creation evidence encoding")
	}
	return DeploymentNetworkCreationEvidence{raw}, nil
}
