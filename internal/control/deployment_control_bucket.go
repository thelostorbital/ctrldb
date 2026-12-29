// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

// Private until a concrete production provider proves all admission conditions.
// Revalidate must establish original audit-bucket custody, elected audit owner,
// current credentials, exact insertion permissions, absence and cleanup readiness
// against this approval. Its receipt alone is not authority. Insert must recheck
// its sealed admission, dispatch once and preserve the original/partial response.
// Verify must bind repeated provider readback to that original insertion response,
// not adopt a same-name resource. No harness envelope may substitute for approval.
type deploymentControlBucketProvider interface {
	RevalidateControlBucket(context.Context, DeploymentApproval, DeploymentAuditBucketCreationEvidence, DeploymentAuditOwnerEvidence) ([]byte, time.Time, error)
	InsertControlBucket(context.Context, provision.ControlBucketCreationRequest, []byte) ([]byte, error)
	VerifyControlBucket(context.Context, provision.ControlBucketCreationRequest, []byte, []byte, time.Time, time.Time) ([]byte, time.Time, error)
}

type deploymentControlBucketStep struct {
	mu            sync.Mutex
	approval      DeploymentApproval
	directory     StateDirectory
	provider      deploymentControlBucketProvider
	clock         func() time.Time
	attempted     bool
	journal       *deploymentControlBucketJournal
	verified      []byte
	auditCreation DeploymentAuditBucketCreationEvidence
	auditOwner    DeploymentAuditOwnerEvidence
}

func newDeploymentControlBucketStep(approval DeploymentApproval, directory StateDirectory, provider deploymentControlBucketProvider, clock func() time.Time, owner DeploymentAuditOwnerEvidence) (*deploymentControlBucketStep, error) {
	if provider == nil || clock == nil || owner.source == nil || !approval.ValidAt(clock().UTC()) {
		return nil, invalidBootstrapRecord("control bucket creation admission unavailable")
	}
	parsed, err := ParseDeploymentApproval(approval.JSON())
	if err != nil {
		return nil, err
	}
	if _, err := NewStateDirectory(directory.path); err != nil {
		return nil, err
	}
	creation, err := owner.source.creationEvidence(parsed)
	if err != nil {
		return nil, err
	}
	if _, _, _, err := owner.ValidateCreation(parsed, creation, clock().UTC()); err != nil {
		return nil, err
	}
	return &deploymentControlBucketStep{approval: parsed, directory: directory, provider: provider, clock: clock, auditCreation: creation, auditOwner: owner}, nil
}

func (s *deploymentControlBucketStep) auditCustodyValid(at time.Time) bool {
	_, _, _, err := s.auditOwner.ValidateCreation(s.approval, s.auditCreation, at)
	return err == nil
}

// Execute preserves every dispatched response before interpreting success. A
// failure consumes the step and leaves records for investigation. There is no
// retry, compensation, implicit lock release or inferred creation on this path.
func (s *deploymentControlBucketStep) Execute(ctx context.Context) ([]byte, error) {
	fail := func(raw []byte) ([]byte, error) {
		return bytes.Clone(raw), invalidBootstrapRecord("control bucket creation incomplete; preserve original records and investigate")
	}
	if s == nil {
		return fail(nil)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.attempted {
		return fail(nil)
	}
	s.attempted = true
	if ctx == nil || ctx.Err() != nil {
		return fail(nil)
	}
	started := s.clock().UTC()
	if !s.approval.ValidAt(started) || !s.auditCustodyValid(started) {
		return fail(nil)
	}
	admissionCtx, cancel := context.WithTimeout(ctx, s.approval.ValidUntil().Sub(started))
	admission, until, err := s.provider.RevalidateControlBucket(admissionCtx, s.approval, s.auditCreation, s.auditOwner)
	admission = bytes.Clone(admission)
	canceled := admissionCtx.Err() != nil
	cancel()
	observed := s.clock().UTC()
	if err != nil || canceled || observed.Before(started) || !s.approval.ValidAt(observed) || !validUTC(until) || !observed.Before(until) || !s.auditCustodyValid(observed) {
		return fail(nil)
	}
	journal, err := prepareDeploymentControlBucketJournal(s.directory, s.approval, admission, until, observed)
	if err != nil {
		return fail(nil)
	}
	s.journal = journal
	dispatched := s.clock().UTC()
	if ctx.Err() != nil || dispatched.Before(observed) {
		return fail(nil)
	}
	request, err := journal.dispatchRequest(dispatched)
	if err != nil {
		return fail(nil)
	}
	dispatchUntil := dispatched.Add(30 * time.Second)
	if journal.until.Before(dispatchUntil) {
		dispatchUntil = journal.until
	}
	beforeInsert := s.clock().UTC()
	if ctx.Err() != nil || beforeInsert.Before(dispatched) || !beforeInsert.Before(dispatchUntil) || !s.auditCustodyValid(beforeInsert) {
		return fail(nil)
	}
	insertCtx, cancel := context.WithTimeout(ctx, dispatchUntil.Sub(beforeInsert))
	response, insertErr := s.provider.InsertControlBucket(insertCtx, request, bytes.Clone(admission))
	response = bytes.Clone(response)
	canceled = insertCtx.Err() != nil
	cancel()
	received := s.clock().UTC()
	// Even canceled/expired calls may have created the bucket. Preserve their
	// direct response before testing context, time, transport or parsing success.
	journalErr := journal.recordResponse(response, insertErr == nil, dispatched, received)
	now := s.clock().UTC()
	if journalErr != nil || insertErr != nil || canceled || ctx.Err() != nil || now.Before(received) || !now.Before(journal.until) || journal.unchanged() != nil || !s.auditCustodyValid(now) {
		return fail(response)
	}
	verifyCtx, cancel := context.WithTimeout(ctx, journal.until.Sub(now))
	proof, verifiedUntil, verifyErr := s.provider.VerifyControlBucket(verifyCtx, detachControlBucketRequest(journal.request), bytes.Clone(admission), bytes.Clone(response), dispatched, received)
	proof = bytes.Clone(proof)
	canceled = verifyCtx.Err() != nil
	cancel()
	finished := s.clock().UTC()
	if len(proof) > 512<<10 {
		return fail(response)
	}
	// Partial verification bytes are forensic evidence, never completion proof.
	journalErr = journal.write("verification", struct {
		Schema                 string
		Evidence               []byte
		Succeeded              bool
		ObservedAt, ValidUntil time.Time
	}{"DeploymentControlBucketVerificationAttemptV1", proof, verifyErr == nil, finished, verifiedUntil})
	if journalErr != nil || verifyErr != nil || canceled || ctx.Err() != nil || finished.Before(now) || !finished.Before(journal.until) || !validUTC(verifiedUntil) || !finished.Before(verifiedUntil) || len(proof) == 0 || !json.Valid(proof) || !s.auditCustodyValid(finished) {
		return fail(response)
	}
	if journal.until.Before(verifiedUntil) {
		verifiedUntil = journal.until
	}
	verified, err := json.Marshal(struct {
		Schema                         string
		Scope                          DeploymentOwnershipScope
		Intent, Response, Verification json.RawMessage
		ValidUntil                     time.Time
	}{"DeploymentControlBucketCreationV1", s.approval.Scope(), journal.records["intent"].data, journal.records["response"].data, journal.records["verification"].data, verifiedUntil})
	if err != nil {
		return fail(response)
	}
	if err := journal.write("verified", json.RawMessage(verified)); err != nil {
		return fail(response)
	}
	at := s.clock().UTC()
	if ctx.Err() != nil || at.Before(finished) || !at.Before(verifiedUntil) || journal.unchanged() != nil || !s.auditCustodyValid(at) {
		return fail(response)
	}
	s.verified = bytes.Clone(verified)
	return bytes.Clone(response), nil
}

func detachControlBucketRequest(request provision.ControlBucketCreationRequest) provision.ControlBucketCreationRequest {
	request.Body = bytes.Clone(request.Body)
	return request
}

// DeploymentControlBucketCreationEvidence can only be issued by a completed
// local creation controller. It preserves original intent, direct response and
// readback; it is not permission, current provider state or deletion authority.
// There is deliberately no constructor from saved JSON.
type DeploymentControlBucketCreationEvidence struct{ document []byte }

func (e DeploymentControlBucketCreationEvidence) JSON() []byte { return bytes.Clone(e.document) }

func (s *deploymentControlBucketStep) creationEvidence(approval DeploymentApproval) (DeploymentControlBucketCreationEvidence, error) {
	fail := func() (DeploymentControlBucketCreationEvidence, error) {
		return DeploymentControlBucketCreationEvidence{}, invalidBootstrapRecord("control bucket creation custody unavailable")
	}
	if s == nil {
		return fail()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.verified) == 0 || s.journal == nil || len(s.journal.records) != 4 || !bytes.Equal(approval.JSON(), s.approval.JSON()) || s.journal.unchanged() != nil || !bytes.Equal(s.journal.records["verified"].data, s.verified) {
		return fail()
	}
	return DeploymentControlBucketCreationEvidence{bytes.Clone(s.verified)}, nil
}
