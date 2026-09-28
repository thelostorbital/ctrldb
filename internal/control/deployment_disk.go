// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

// Private until the concrete provisioning approval/provider boundary is wired.
// Revalidate must independently bind the request to the approved production
// plan and prove current credentials, exact permissions, absence, image identity
// and cleanup custody prerequisites. Ownership alone is never authorization.
// The returned deadline is the earliest expiry of approval and all required
// provider evidence; it must never be extended by journaling or lease renewal.
// Insert sends exactly once; Verify uses its original response, never a listing.
type deploymentDiskProvider interface {
	RevalidateDisk(context.Context, DeploymentOwnershipScope, provision.DiskCreationRequest, string, OwnershipEvidence) (time.Time, error)
	InsertDisk(context.Context, provision.DiskCreationRequest, string) ([]byte, error)
	VerifyDisk(context.Context, provision.DiskCreationRequest, string, []byte, time.Time, time.Time) ([]byte, error)
}

type deploymentDiskStep struct {
	mu              sync.Mutex
	firewall        *deploymentNetworkResourceStep
	prior           *deploymentDiskStep
	predecessorJSON []byte
	owner           *DeploymentOwnership
	scope           DeploymentOwnershipScope
	request         provision.DiskCreationRequest
	provider        deploymentDiskProvider
	directory       StateDirectory
	identity        os.FileInfo
	clock           func() time.Time
	consumed        bool
	completed       bool
	records         map[string]deploymentAdmissionFile
}

func newDeploymentDiskStep(owner *DeploymentOwnership, request provision.DiskCreationRequest, directory StateDirectory, provider deploymentDiskProvider, clock func() time.Time) (*deploymentDiskStep, error) {
	fail := func() (*deploymentDiskStep, error) { return nil, invalidBootstrapRecord("deployment disk admission") }
	if owner == nil || provider == nil || clock == nil || (request.ResourceID != "boot-disk" && request.ResourceID != "data-disk") || len(request.Body) == 0 || len(request.Body) > 16<<10 || !json.Valid(request.Body) {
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
	request = detachDiskRequest(request)
	return &deploymentDiskStep{owner: owner, scope: scope, request: request, provider: provider, directory: directory, identity: identity, clock: clock, records: map[string]deploymentAdmissionFile{}}, nil
}
func detachDiskRequest(r provision.DiskCreationRequest) provision.DiskCreationRequest {
	r.Body = bytes.Clone(r.Body)
	r.CreationPermissions = append([]provision.PermissionTarget(nil), r.CreationPermissions...)
	if r.ExpectedImage != nil {
		image := *r.ExpectedImage
		r.ExpectedImage = &image
	}
	return r
}
func (s *deploymentDiskStep) checkDirectory() error {
	if s.firewall != nil {
		prior := s.firewall.JSON()
		if s.prior != nil {
			prior = s.prior.JSON()
		}
		if len(prior) == 0 || !bytes.Equal(prior, s.predecessorJSON) {
			return invalidBootstrapRecord("original disk predecessor changed")
		}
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
func (s *deploymentDiskStep) write(kind string, value any) ([]byte, error) {
	if err := s.checkDirectory(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > 512<<10 {
		return nil, ErrInvalidStateFile
	}
	path := filepath.Join(s.directory.path, "deployment-disk-"+s.scope.OperationID+"-"+s.request.ResourceID+"."+kind+".json")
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

// Refuse leftover result or verified records before dispatch. A late conflict
// would prevent durable recording of an already submitted provider operation.
func (s *deploymentDiskStep) journalVacant(kinds ...string) bool {
	for _, kind := range kinds {
		path := filepath.Join(s.directory.path, "deployment-disk-"+s.scope.OperationID+"-"+s.request.ResourceID+"."+kind+".json")
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}

// Execute consumes the local handle before validation. Any failure requires
// investigation; no retry, compensation, lock release or second insertion is
// hidden here. Partial provider bytes are returned even if persistence fails.
func (s *deploymentDiskStep) Execute(ctx context.Context) ([]byte, error) {
	if s == nil {
		return nil, invalidBootstrapRecord("deployment disk step unavailable")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func(raw []byte) ([]byte, error) {
		return bytes.Clone(raw), invalidBootstrapRecord("deployment disk incomplete; preserve original evidence and investigate")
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
	ownership, err = s.owner.duringWork(ctx, *approvalUntil, func(workCtx context.Context) error {
		var revalidationErr error
		authorizedUntil, revalidationErr = s.provider.RevalidateDisk(workCtx, s.scope, detachDiskRequest(s.request), requestID, initialOwnership)
		return revalidationErr
	})
	validatedAt := s.clock().UTC()
	if err != nil || authorizedUntil.IsZero() || ctx.Err() != nil || validatedAt.Before(started) || !validatedAt.Before(authorizedUntil) || !ownership.FreshAt(validatedAt) {
		return fail(nil)
	}
	if approvalUntil.Before(authorizedUntil) {
		authorizedUntil = *approvalUntil
	}
	dispatchedAt := s.clock().UTC()
	if dispatchedAt.Before(validatedAt) || !dispatchedAt.Before(authorizedUntil) || !ownership.FreshAt(dispatchedAt) {
		return fail(nil)
	}
	predecessorSHA256 := ""
	if len(s.predecessorJSON) != 0 {
		predecessorSHA256 = fmt.Sprintf("%x", sha256.Sum256(s.predecessorJSON))
	}
	_, err = s.write("intent", struct {
		Schema            string
		Scope             DeploymentOwnershipScope
		Request           provision.DiskCreationRequest
		RequestID         string
		DispatchedAt      time.Time
		AuthorizedUntil   time.Time
		Ownership         json.RawMessage
		PredecessorSHA256 string `json:",omitempty"`
	}{"DeploymentDiskIntentV1", s.scope, s.request, requestID, dispatchedAt, authorizedUntil, ownership.JSON(), predecessorSHA256})
	now := s.clock().UTC()
	if err != nil || ctx.Err() != nil || now.Before(dispatchedAt) || !now.Before(authorizedUntil) || !ownership.FreshAt(now) || s.checkDirectory() != nil || !s.journalVacant("result", "verification", "verified") {
		return fail(nil)
	}
	dispatchUntil := authorizedUntil
	if ownership.ValidUntil().Before(dispatchUntil) {
		dispatchUntil = ownership.ValidUntil()
	}
	callCtx, cancel := context.WithTimeout(ctx, dispatchUntil.Sub(now))
	response, insertErr := s.provider.InsertDisk(callCtx, detachDiskRequest(s.request), requestID)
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
	}{"DeploymentDiskResultV1", requestID, response, insertErr == nil, receivedAt})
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
		proof, verifyErr = s.provider.VerifyDisk(verifyCtx, detachDiskRequest(s.request), requestID, bytes.Clone(response), dispatchedAt, receivedAt)
		proof = bytes.Clone(proof)
		return verifyErr
	})
	now = s.clock().UTC()
	if len(proof) > 128<<10 || (len(proof) != 0 && !json.Valid(proof)) {
		return fail(response)
	}
	// Preserve the original completed operation even if disk readback fails.
	_, journalErr := s.write("verification", struct {
		Schema, RequestID string
		Evidence          []byte
		Succeeded         bool
		ObservedAt        time.Time
	}{"DeploymentDiskVerificationAttemptV1", requestID, proof, err == nil, now})
	if journalErr != nil || err != nil || len(proof) == 0 || ctx.Err() != nil || now.Before(verificationStarted) || !now.Before(authorizedUntil) || !current.FreshAt(now) {
		return fail(response)
	}
	_, err = s.write("verified", struct {
		Schema, RequestID string
		Proof             json.RawMessage
		Ownership         json.RawMessage
	}{"DeploymentDiskVerifiedV1", requestID, proof, current.JSON()})
	finished := s.clock().UTC()
	if err != nil || ctx.Err() != nil || finished.Before(now) || !finished.Before(authorizedUntil) || !current.FreshAt(finished) || s.checkDirectory() != nil {
		return fail(response)
	}
	s.completed = true
	return bytes.Clone(response), nil
}

// DeploymentDiskEvidence retains original journals, never deletion authority.
type DeploymentDiskEvidence struct{ step *deploymentDiskStep }

func (e DeploymentDiskEvidence) JSON() []byte { return e.step.JSON() }
func (s *deploymentDiskStep) JSON() []byte {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.completed || len(s.records) != 4 || s.checkDirectory() != nil {
		return nil
	}
	records := make([]json.RawMessage, 0, 4)
	for _, kind := range []string{"intent", "result", "verification", "verified"} {
		path := filepath.Join(s.directory.path, "deployment-disk-"+s.scope.OperationID+"-"+s.request.ResourceID+"."+kind+".json")
		r, ok := s.records[path]
		if !ok {
			return nil
		}
		records = append(records, bytes.Clone(r.data))
	}
	raw, err := json.Marshal(struct {
		Schema  string
		Scope   DeploymentOwnershipScope
		Records []json.RawMessage
	}{"DeploymentDiskCreationEvidenceV1", s.scope, records})
	if err != nil {
		return nil
	}
	return raw
}

type DeploymentDiskOptions struct {
	Owner     *DeploymentOwnership
	Approval  DeploymentApproval
	Provider  deploymentDiskProvider
	Directory StateDirectory
	Clock     func() time.Time
}

func CreateDeploymentBootDisk(ctx context.Context, o DeploymentDiskOptions, firewall DeploymentAdminFirewallEvidence) (DeploymentDiskEvidence, []byte, error) {
	return createDeploymentDisk(ctx, o, firewall.step, nil, "boot-disk")
}
func CreateDeploymentDataDisk(ctx context.Context, o DeploymentDiskOptions, boot DeploymentDiskEvidence) (DeploymentDiskEvidence, []byte, error) {
	if boot.step == nil {
		return DeploymentDiskEvidence{}, nil, invalidBootstrapRecord("original boot disk required")
	}
	return createDeploymentDisk(ctx, o, boot.step.firewall, boot.step, "data-disk")
}
func createDeploymentDisk(ctx context.Context, o DeploymentDiskOptions, firewall *deploymentNetworkResourceStep, prior *deploymentDiskStep, id string) (DeploymentDiskEvidence, []byte, error) {
	fail := func() (DeploymentDiskEvidence, []byte, error) {
		return DeploymentDiskEvidence{}, nil, invalidBootstrapRecord("original disk prerequisites required")
	}
	if ctx == nil || ctx.Err() != nil || o.Clock == nil || o.Owner == nil || firewall == nil || firewall.owner != o.Owner || firewall.schema != "DeploymentAdminFirewall" || o.Approval.Scope() != firewall.scope || !o.Approval.ValidAt(o.Clock().UTC()) {
		return fail()
	}
	predecessor := firewall.JSON()
	if prior != nil {
		if prior.owner != o.Owner || prior.firewall != firewall || prior.request.ResourceID != "boot-disk" {
			return fail()
		}
		predecessor = prior.JSON()
	}
	if len(predecessor) == 0 {
		return fail()
	}
	plan, err := o.Approval.ReviewedPlan()
	if err != nil {
		return fail()
	}
	request, err := plan.DiskRequest(id, o.Clock().UTC())
	if err != nil {
		return fail()
	}
	step, err := newDeploymentDiskStep(o.Owner, request, o.Directory, o.Provider, o.Clock)
	if err != nil {
		return fail()
	}
	step.firewall, step.prior, step.predecessorJSON = firewall, prior, bytes.Clone(predecessor)
	raw, err := step.Execute(ctx)
	return DeploymentDiskEvidence{step}, raw, err
}
