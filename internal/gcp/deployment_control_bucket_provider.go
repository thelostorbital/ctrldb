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

// One provider is attached to the same SDK audit election that precedes control
// creation. The election gate supplies current spending/cleanup admission; this
// provider additionally verifies exact project insertion permissions and absence.
// It remains private until the complete production factory is connected.
type deploymentControlBucketProvider struct {
	mu                                sync.Mutex
	election                          *deploymentAuditOwnerProvider
	state                             string
	approval                          control.DeploymentApproval
	creation                          control.DeploymentAuditBucketCreationEvidence
	owner                             control.DeploymentAuditOwnerEvidence
	prerequisites                     deploymentBucketCreationPrerequisites
	target                            sdkControlBucketInsertTarget
	admission, response               []byte
	last, until, dispatched, received time.Time
}

func newDeploymentControlBucketProvider(election *deploymentAuditOwnerProvider) (*deploymentControlBucketProvider, error) {
	if election == nil || election.read == nil || election.read.clock == nil || election.gate == nil || !election.runtime.matches(election.read.boundary) {
		return nil, errControlBucketInsert
	}
	return &deploymentControlBucketProvider{election: election, state: "new"}, nil
}

func (p *deploymentControlBucketProvider) fresh(ctx context.Context) bool {
	if ctx == nil || ctx.Err() != nil || p.election == nil || p.election.read == nil || p.election.read.clock == nil {
		return false
	}
	at := p.election.read.clock().UTC()
	if at.Before(p.last) || !at.Before(p.until) || !p.prerequisites.freshFor(p.approval, at) {
		return false
	}
	p.last = at
	_, _, _, err := p.owner.ValidateCreation(p.approval, p.creation, at)
	return err == nil
}

func (p *deploymentControlBucketProvider) RevalidateControlBucket(ctx context.Context, a control.DeploymentApproval, creation control.DeploymentAuditBucketCreationEvidence, owner control.DeploymentAuditOwnerEvidence) ([]byte, time.Time, error) {
	fail := func() ([]byte, time.Time, error) { return nil, time.Time{}, errControlBucketInsert }
	if p == nil {
		return fail()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	prior := p.state
	p.state = "failed"
	if prior != "new" || ctx == nil || ctx.Err() != nil || p.election == nil || p.election.read == nil || p.election.read.clock == nil {
		return fail()
	}
	c := p.election.read
	started := c.clock().UTC()
	if _, _, _, err := owner.ValidateCreation(a, creation, started); err != nil {
		return fail()
	}
	until := started.Add(c.evidenceTTL)
	if a.ValidUntil().Before(until) {
		until = a.ValidUntil()
	}
	if !started.Before(until) {
		return fail()
	}
	call, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	prerequisites, err := c.observeBucketCreationPrerequisites(call, a, "control")
	if err != nil {
		return fail()
	}
	election, ownerUntil, err := p.election.RevalidateElectedOwner(call, a, creation, owner)
	finished := c.clock().UTC()
	if err != nil || call.Err() != nil || finished.Before(started) || !finished.Before(until) || !prerequisites.freshFor(a, finished) || !iamValidUTC(ownerUntil) || !finished.Before(ownerUntil) {
		return fail()
	}
	if ownerUntil.Before(until) {
		until = ownerUntil
	}
	if prerequisites.validUntil.Before(until) {
		until = prerequisites.validUntil
	}
	request := prerequisites.request
	target := sdkControlBucketInsertTarget{Account: a.Scope().Account, Project: request.Project, Body: bytes.Clone(request.Body)}
	if !target.valid() {
		return fail()
	}
	admission, err := json.Marshal(struct {
		Schema                  string
		Scope                   control.DeploymentOwnershipScope
		Prerequisites, Election json.RawMessage
		ValidUntil              time.Time
	}{"DeploymentControlBucketAdmissionV1", a.Scope(), prerequisites.JSON(), election, until})
	if err != nil || len(admission) > 128<<10 {
		return fail()
	}
	p.approval, p.creation, p.owner = a, creation, owner
	p.prerequisites, p.target = prerequisites, target
	p.admission, p.last, p.until = admission, finished, until
	if !p.fresh(call) {
		return fail()
	}
	p.state = "admitted"
	return bytes.Clone(admission), until, nil
}

func (p *deploymentControlBucketProvider) requestMatches(request provision.ControlBucketCreationRequest) bool {
	original := p.prerequisites.request
	return request.ResourceID == original.ResourceID && request.Project == original.Project && request.Location == original.Location && bytes.Equal(request.Body, original.Body)
}

func (p *deploymentControlBucketProvider) InsertControlBucket(ctx context.Context, request provision.ControlBucketCreationRequest, admission []byte) ([]byte, error) {
	if p == nil {
		return nil, errControlBucketInsert
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	prior := p.state
	p.state = "failed"
	if prior != "admitted" || !p.requestMatches(request) || len(admission) == 0 || !bytes.Equal(admission, p.admission) || !p.fresh(ctx) {
		return nil, errControlBucketInsert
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
	if c := p.election.read; c.googleIdentity != nil {
		response, err = c.googleIdentity.insertReviewedBucket(call, p.target, "2592000", "ControlBucketInsertFailureV1")
	} else {
		response, err = c.boundary.insertProvisionedControlBucket(call, p.election.runtime, p.target)
	}
	p.response = bytes.Clone(response)
	p.received = p.election.read.clock().UTC()
	if err != nil || call.Err() != nil || p.received.Before(p.dispatched) || !p.received.Before(until) || !p.fresh(call) || p.last.Before(p.received) || len(response) == 0 || len(response) > 64<<10 {
		return bytes.Clone(p.response), errControlBucketInsert
	}
	p.state = "inserted"
	return bytes.Clone(p.response), nil
}

func (p *deploymentControlBucketProvider) VerifyControlBucket(ctx context.Context, request provision.ControlBucketCreationRequest, admission, response []byte, dispatched, received time.Time) ([]byte, time.Time, error) {
	fail := func() ([]byte, time.Time, error) { return nil, time.Time{}, errControlBucketInsert }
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
	submission, err := parseControlBucketSubmission(p.response, p.target, p.prerequisites.projectNumber, p.dispatched, p.received)
	if err != nil {
		return fail()
	}
	call, cancel := context.WithTimeout(ctx, p.until.Sub(p.last))
	defer cancel()
	proof, until, err := p.election.read.verifySubmittedControlBucket(call, submission)
	if err != nil || !p.fresh(call) || !iamValidUTC(until) || !p.last.Before(until) {
		return fail()
	}
	// Neither a successful insert nor matching bucket metadata substitutes for
	// continued possession of the original remote audit-owner generation.
	_, ownerUntil, err := p.election.RevalidateElectedOwner(call, p.approval, p.creation, p.owner)
	if err != nil || !p.fresh(call) || !iamValidUTC(ownerUntil) || !p.last.Before(ownerUntil) {
		return fail()
	}
	if ownerUntil.Before(until) {
		until = ownerUntil
	}
	if p.until.Before(until) {
		until = p.until
	}
	// The custody decoder requires the persisted readback and its enclosing
	// verification to carry the same deadline. A shorter owner/admission window
	// must narrow the proof too; returning only a shorter outer deadline breaks
	// the original-creation handoff into lock acquisition.
	var verification controlBucketCreationVerification
	if json.Unmarshal(proof, &verification) != nil || verification.ValidUntil.Before(until) || !verification.DispatchedAt.Equal(p.dispatched) || !verification.ReceivedAt.Equal(p.received) {
		return fail()
	}
	verification.ValidUntil = until
	// The original response was first checked against our narrower transport
	// interval. Persist the enclosing controller interval now so its durable
	// response record and this proof agree even with a real advancing clock.
	verification.DispatchedAt, verification.ReceivedAt = dispatched, received
	proof, err = json.Marshal(verification)
	if err != nil || !p.fresh(call) || !p.last.Before(until) {
		return fail()
	}
	p.state = "verified"
	return bytes.Clone(proof), until, nil
}
