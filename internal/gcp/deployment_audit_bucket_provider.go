// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// The first provider in CreateDeploymentStorage. It creates only the reviewed
// unlocked audit profile, once, after current project prerequisites and the
// same spending/cleanup gate used by subsequent storage steps. Retention is a
// separate later operation. No matching resource can replace an insert response.
type deploymentAuditBucketProvider struct {
	mu                                sync.Mutex
	read                              *ReadClient
	runtime                           sdkRuntime
	gate                              deploymentStorageGate
	state                             string
	approval                          control.DeploymentApproval
	prerequisites                     deploymentBucketCreationPrerequisites
	request                           provision.AuditBucketCreationRequest
	target                            sdkAuditBucketInsertTarget
	admission, response               []byte
	last, until, dispatched, received time.Time
}

func newDeploymentAuditBucketProvider(c *ReadClient, runtime sdkRuntime, gate deploymentStorageGate) (*deploymentAuditBucketProvider, error) {
	if c == nil || c.clock == nil || c.evidenceTTL <= 0 || gate == nil || !runtime.matches(c.boundary) {
		return nil, errAuditBucketInsert
	}
	return &deploymentAuditBucketProvider{read: c, runtime: runtime, gate: gate, state: "new"}, nil
}

func (p *deploymentAuditBucketProvider) fresh(ctx context.Context) bool {
	if ctx == nil || ctx.Err() != nil || p.read == nil || p.read.clock == nil {
		return false
	}
	at := p.read.clock().UTC()
	if at.Before(p.last) || !at.Before(p.until) || !p.prerequisites.freshFor(p.approval, at) {
		return false
	}
	p.last = at
	return true
}

func (p *deploymentAuditBucketProvider) RevalidateAuditBucket(ctx context.Context, a control.DeploymentApproval) ([]byte, time.Time, error) {
	fail := func() ([]byte, time.Time, error) { return nil, time.Time{}, errAuditBucketInsert }
	if p == nil {
		return fail()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	prior := p.state
	p.state = "failed"
	if prior != "new" || ctx == nil || ctx.Err() != nil || p.read == nil || p.read.clock == nil || p.gate == nil || !p.runtime.matches(p.read.boundary) {
		return fail()
	}
	started := p.read.clock().UTC()
	request, target, err := auditCreationTarget(a, started)
	if err != nil {
		return fail()
	}
	until := started.Add(p.read.evidenceTTL)
	if a.ValidUntil().Before(until) {
		until = a.ValidUntil()
	}
	if !started.Before(until) {
		return fail()
	}
	call, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	prerequisites, err := p.read.observeAuditCreationPrerequisites(call, a)
	if err != nil {
		return fail()
	}
	receipt, gateUntil, err := p.gate.RevalidateAuditCreation(call, a, prerequisites)
	receipt = bytes.Clone(receipt)
	finished := p.read.clock().UTC()
	if err != nil || call.Err() != nil || finished.Before(started) || !finished.Before(until) || !prerequisites.freshFor(a, finished) || !iamValidUTC(gateUntil) || !finished.Before(gateUntil) || len(receipt) == 0 || len(receipt) > 64<<10 || !json.Valid(receipt) {
		return fail()
	}
	if gateUntil.Before(until) {
		until = gateUntil
	}
	if prerequisites.validUntil.Before(until) {
		until = prerequisites.validUntil
	}
	admission, err := json.Marshal(struct {
		Schema        string
		Scope         control.DeploymentOwnershipScope
		Prerequisites json.RawMessage
		Gate          []byte
		ValidUntil    time.Time
	}{"DeploymentAuditBucketAdmissionV1", a.Scope(), prerequisites.JSON(), receipt, until})
	if err != nil || len(admission) > 128<<10 {
		return fail()
	}
	p.approval, p.prerequisites, p.request, p.target = a, prerequisites, request, target
	p.admission, p.last, p.until = admission, finished, until
	if !p.fresh(call) {
		return fail()
	}
	p.state = "admitted"
	return bytes.Clone(admission), until, nil
}

func (p *deploymentAuditBucketProvider) requestMatches(request provision.AuditBucketCreationRequest) bool {
	return request.ResourceID == p.request.ResourceID && request.Project == p.request.Project && request.Location == p.request.Location && request.RetentionAfterOwnership == p.request.RetentionAfterOwnership && bytes.Equal(request.Body, p.request.Body)
}

func (p *deploymentAuditBucketProvider) InsertAuditBucket(ctx context.Context, request provision.AuditBucketCreationRequest, admission []byte) ([]byte, error) {
	if p == nil {
		return nil, errAuditBucketInsert
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	prior := p.state
	p.state = "failed"
	if prior != "admitted" || !p.requestMatches(request) || len(admission) == 0 || !bytes.Equal(admission, p.admission) || !p.fresh(ctx) {
		return nil, errAuditBucketInsert
	}
	p.dispatched = p.last
	until := p.dispatched.Add(sdkCallTimeout)
	if p.until.Before(until) {
		until = p.until
	}
	call, cancel := context.WithTimeout(ctx, until.Sub(p.dispatched))
	defer cancel()
	var response []byte
	var err error
	if p.read.googleIdentity != nil {
		response, err = p.read.googleIdentity.insertReviewedBucket(call, sdkControlBucketInsertTarget(p.target), "0", "AuditBucketInsertFailureV1")
	} else {
		response, err = p.read.boundary.insertProvisionedAuditBucket(call, p.runtime, p.target)
	}
	p.response = bytes.Clone(response)
	p.received = p.read.clock().UTC()
	if err != nil || call.Err() != nil || p.received.Before(p.dispatched) || !p.received.Before(until) || !p.fresh(call) || p.last.Before(p.received) || len(response) == 0 || len(response) > 64<<10 {
		return bytes.Clone(p.response), errAuditBucketInsert
	}
	p.state = "inserted"
	return bytes.Clone(p.response), nil
}

func (p *deploymentAuditBucketProvider) VerifyAuditBucket(ctx context.Context, request provision.AuditBucketCreationRequest, admission, response []byte, dispatched, received time.Time) ([]byte, time.Time, error) {
	fail := func() ([]byte, time.Time, error) { return nil, time.Time{}, errAuditBucketInsert }
	if p == nil {
		return fail()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	prior := p.state
	p.state = "failed"
	if prior != "inserted" || !p.requestMatches(request) || !bytes.Equal(admission, p.admission) || !bytes.Equal(response, p.response) || !iamValidUTC(dispatched) || !iamValidUTC(received) || dispatched.After(p.dispatched) || received.Before(p.received) || received.Sub(dispatched) > sdkCallTimeout || !p.fresh(ctx) || received.After(p.last) {
		return fail()
	}
	// Validate against our actual transport interval before accepting the wider
	// controller journal interval used in the final durable custody document.
	submission, err := parseAuditBucketSubmission(p.response, p.target, p.prerequisites.projectNumber, p.dispatched, p.received)
	if err != nil {
		return fail()
	}
	call, cancel := context.WithTimeout(ctx, p.until.Sub(p.last))
	defer cancel()
	proof, until, err := p.read.verifySubmittedAuditBucket(call, submission)
	if err != nil || !p.fresh(call) || !iamValidUTC(until) || !p.last.Before(until) {
		return fail()
	}
	if p.until.Before(until) {
		until = p.until
	}
	var verification auditBucketCreationVerification
	if json.Unmarshal(proof, &verification) != nil || verification.ValidUntil.Before(until) || !verification.DispatchedAt.Equal(p.dispatched) || !verification.ReceivedAt.Equal(p.received) {
		return fail()
	}
	verification.ValidUntil = until
	verification.DispatchedAt, verification.ReceivedAt = dispatched, received
	proof, err = json.Marshal(verification)
	if err != nil || !p.fresh(call) || !p.last.Before(until) {
		return fail()
	}
	p.state = "verified"
	return bytes.Clone(proof), until, nil
}
