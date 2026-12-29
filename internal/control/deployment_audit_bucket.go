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
// Revalidate must establish current credentials, exact creation permissions,
// authoritative absence, reviewed spending bounds and cleanup readiness
// against this approval. Its receipt alone is not authority. Insert must recheck
// its sealed admission, dispatch Body once and preserve the original/partial
// response. RetentionAfterOwnership is review data, never an insert action.
// Verify must bind repeated provider readback to that original insertion response,
// not adopt a same-name resource. This first step does not lock retention or
// adopt an existing audit bucket. A later owner election must use only its
// original creation custody. No harness envelope may substitute for approval.
type deploymentAuditBucketProvider interface {
	RevalidateAuditBucket(context.Context, DeploymentApproval) ([]byte, time.Time, error)
	InsertAuditBucket(context.Context, provision.AuditBucketCreationRequest, []byte) ([]byte, error)
	VerifyAuditBucket(context.Context, provision.AuditBucketCreationRequest, []byte, []byte, time.Time, time.Time) ([]byte, time.Time, error)
}

type deploymentAuditBucketStep struct {
	mu        sync.Mutex
	approval  DeploymentApproval
	directory StateDirectory
	provider  deploymentAuditBucketProvider
	clock     func() time.Time
	attempted bool
	journal   *deploymentAuditBucketJournal
	verified  []byte
}

func newDeploymentAuditBucketStep(approval DeploymentApproval, directory StateDirectory, provider deploymentAuditBucketProvider, clock func() time.Time) (*deploymentAuditBucketStep, error) {
	if provider == nil || clock == nil || !approval.ValidAt(clock().UTC()) {
		return nil, invalidBootstrapRecord("audit bucket creation admission unavailable")
	}
	parsed, err := ParseDeploymentApproval(approval.JSON())
	if err != nil {
		return nil, err
	}
	if _, err := NewStateDirectory(directory.path); err != nil {
		return nil, err
	}
	return &deploymentAuditBucketStep{approval: parsed, directory: directory, provider: provider, clock: clock}, nil
}

// Execute preserves every dispatched response before interpreting success. A
// failure consumes the step and leaves records for investigation. There is no
// retry, compensation, implicit lock release or inferred creation on this path.
func (s *deploymentAuditBucketStep) Execute(ctx context.Context) ([]byte, error) {
	fail := func(raw []byte) ([]byte, error) {
		return bytes.Clone(raw), invalidBootstrapRecord("audit bucket creation incomplete; preserve original records and investigate")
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
	if !s.approval.ValidAt(started) {
		return fail(nil)
	}
	admissionCtx, cancel := context.WithTimeout(ctx, s.approval.ValidUntil().Sub(started))
	admission, until, err := s.provider.RevalidateAuditBucket(admissionCtx, s.approval)
	admission = bytes.Clone(admission)
	canceled := admissionCtx.Err() != nil
	cancel()
	observed := s.clock().UTC()
	if err != nil || canceled || observed.Before(started) || !s.approval.ValidAt(observed) || !validUTC(until) || !observed.Before(until) {
		return fail(nil)
	}
	journal, err := prepareDeploymentAuditBucketJournal(s.directory, s.approval, admission, until, observed)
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
	if ctx.Err() != nil || beforeInsert.Before(dispatched) || !beforeInsert.Before(dispatchUntil) {
		return fail(nil)
	}
	insertCtx, cancel := context.WithTimeout(ctx, dispatchUntil.Sub(beforeInsert))
	response, insertErr := s.provider.InsertAuditBucket(insertCtx, request, bytes.Clone(admission))
	response = bytes.Clone(response)
	canceled = insertCtx.Err() != nil
	cancel()
	received := s.clock().UTC()
	// Even canceled/expired calls may have created the bucket. Preserve their
	// direct response before testing context, time, transport or parsing success.
	journalErr := journal.recordResponse(response, insertErr == nil, dispatched, received)
	now := s.clock().UTC()
	if journalErr != nil || insertErr != nil || canceled || ctx.Err() != nil || now.Before(received) || !now.Before(journal.until) || journal.unchanged() != nil {
		return fail(response)
	}
	verifyCtx, cancel := context.WithTimeout(ctx, journal.until.Sub(now))
	proof, verifiedUntil, verifyErr := s.provider.VerifyAuditBucket(verifyCtx, detachAuditBucketRequest(journal.request), bytes.Clone(admission), bytes.Clone(response), dispatched, received)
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
	}{"DeploymentAuditBucketVerificationAttemptV1", proof, verifyErr == nil, finished, verifiedUntil})
	if journalErr != nil || verifyErr != nil || canceled || ctx.Err() != nil || finished.Before(now) || !finished.Before(journal.until) || !validUTC(verifiedUntil) || !finished.Before(verifiedUntil) || len(proof) == 0 || !json.Valid(proof) {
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
	}{"DeploymentAuditBucketCreationV1", s.approval.Scope(), journal.records["intent"].data, journal.records["response"].data, journal.records["verification"].data, verifiedUntil})
	if err != nil {
		return fail(response)
	}
	if err := journal.write("verified", json.RawMessage(verified)); err != nil {
		return fail(response)
	}
	at := s.clock().UTC()
	if ctx.Err() != nil || at.Before(finished) || !at.Before(verifiedUntil) || journal.unchanged() != nil {
		return fail(response)
	}
	s.verified = bytes.Clone(verified)
	return bytes.Clone(response), nil
}

func detachAuditBucketRequest(request provision.AuditBucketCreationRequest) provision.AuditBucketCreationRequest {
	request.Body = bytes.Clone(request.Body)
	return request
}

// DeploymentAuditBucketCreationEvidence can only be issued by a completed
// local creation controller. It preserves original intent, direct response and
// readback; it is not permission, current provider state or deletion authority.
// There is deliberately no constructor from saved JSON.
type DeploymentAuditBucketCreationEvidence struct{ document []byte }

func (e DeploymentAuditBucketCreationEvidence) JSON() []byte { return bytes.Clone(e.document) }

func (s *deploymentAuditBucketStep) creationEvidence(approval DeploymentApproval) (DeploymentAuditBucketCreationEvidence, error) {
	fail := func() (DeploymentAuditBucketCreationEvidence, error) {
		return DeploymentAuditBucketCreationEvidence{}, invalidBootstrapRecord("audit bucket creation custody unavailable")
	}
	if s == nil {
		return fail()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.verified) == 0 || s.journal == nil || len(s.journal.records) != 4 || !bytes.Equal(approval.JSON(), s.approval.JSON()) || s.journal.unchanged() != nil || !bytes.Equal(s.journal.records["verified"].data, s.verified) {
		return fail()
	}
	return DeploymentAuditBucketCreationEvidence{bytes.Clone(s.verified)}, nil
}

// DeploymentStorageOptions supplies the existing creation/election providers
// for one reviewed bootstrap. Each provider must enforce its own current
// admission; this sequence never treats a local receipt as cloud authority.
type DeploymentStorageOptions struct {
	// Clock shares the provider clock for deadline checks; nil uses the system clock.
	Clock     func() time.Time
	Approval  DeploymentApproval
	Directory StateDirectory
	Holder    BootstrapHolderV1
	Audit     deploymentAuditBucketProvider
	Election  deploymentAuditOwnerProvider
	Control   deploymentControlBucketProvider
}

// CreateDeploymentStorage creates audit storage, elects its original owner,
// then creates control storage. It intentionally does not lock audit retention,
// acquire an environment lease, retry, adopt, or compensate. On any incomplete
// attempt, original records remain available for investigation.
func CreateDeploymentStorage(ctx context.Context, o DeploymentStorageOptions) (DeploymentControlBucketCreationEvidence, error) {
	clock := o.Clock
	if clock == nil {
		clock = time.Now
	}
	return createDeploymentStorage(ctx, o, clock)
}

func createDeploymentStorage(ctx context.Context, o DeploymentStorageOptions, clock func() time.Time) (DeploymentControlBucketCreationEvidence, error) {
	fail := func(cause error) (DeploymentControlBucketCreationEvidence, error) {
		return DeploymentControlBucketCreationEvidence{}, preserveDeploymentResponse(invalidBootstrapRecord("deployment storage bootstrap incomplete; preserve records and investigate"), cause)
	}
	// Validate every dependency and the eventual owner's identity before the
	// first provider call, so incomplete configuration cannot strand a bucket.
	if ctx == nil || ctx.Err() != nil || clock == nil || o.Audit == nil || o.Election == nil || o.Control == nil || !validHolder(o.Holder) || o.Holder.Account != o.Approval.Scope().Account || o.Holder.Impersonated != "" {
		return fail(nil)
	}
	audit, err := newDeploymentAuditBucketStep(o.Approval, o.Directory, o.Audit, clock)
	if err != nil {
		return fail(err)
	}
	if raw, err := audit.Execute(ctx); err != nil {
		return fail(&deploymentResponseError{safe: err, response: raw})
	}
	prepared, err := audit.prepareOwner(o.Holder)
	if err != nil {
		return fail(err)
	}
	owner, err := audit.electOwner(ctx, prepared, o.Election)
	if err != nil {
		return fail(err)
	}
	control, err := newDeploymentControlBucketStep(o.Approval, o.Directory, o.Control, clock, owner)
	if err != nil {
		return fail(err)
	}
	if raw, err := control.Execute(ctx); err != nil {
		return fail(&deploymentResponseError{safe: err, response: raw})
	}
	evidence, err := control.creationEvidence(o.Approval)
	if err != nil {
		return fail(err)
	}
	return evidence, nil
}
