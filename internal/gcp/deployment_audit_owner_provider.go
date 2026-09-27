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
)

// The concrete gate must establish complete deployment spending/cleanup
// admission as well as fresh original bucket custody, guard and permissions.
// Its receipt is forensic data, never transferable execution authority. Keep
// the adapter and constructor private until the production gate is connected.
type deploymentStorageGate interface {
	// Initial insertion uses project prerequisites; later owner admission also
	// requires original bucket custody and its current protection/permissions.
	RevalidateAuditCreation(context.Context, control.DeploymentApproval, deploymentBucketCreationPrerequisites) ([]byte, time.Time, error)
	RevalidateAuditOwner(context.Context, control.DeploymentApproval, control.DeploymentAuditBucketCreationEvidence, control.AuditObjectName, []byte) (deploymentAuditOwnerAccess, []byte, time.Time, error)
}

// One adapter belongs to one durable controller attempt. State transitions are
// serialized; rejection, cancellation or ambiguity permanently consumes it.
// The controller persists intent/admission BEFORE InsertOwner and its direct
// response BEFORE VerifyOwner. This adapter offers no replay or adoption API.
type deploymentAuditOwnerProvider struct {
	mu                                sync.Mutex
	read                              *ReadClient
	runtime                           sdkRuntime
	gate                              deploymentStorageGate
	state                             string
	target                            sdkDeploymentAuditOwnerInsertTarget
	access                            deploymentAuditOwnerAccess
	admission, response               []byte
	last, until, dispatched, received time.Time
}

func newDeploymentAuditOwnerProvider(c *ReadClient, runtime sdkRuntime, gate deploymentStorageGate) (*deploymentAuditOwnerProvider, error) {
	if c == nil || c.clock == nil || c.evidenceTTL <= 0 || !runtime.matches(c.boundary) || gate == nil {
		return nil, errDeploymentAuditOwnerInsert
	}
	return &deploymentAuditOwnerProvider{read: c, runtime: runtime, gate: gate, state: "new"}, nil
}

func (p *deploymentAuditOwnerProvider) fresh(ctx context.Context) bool {
	if p.read == nil || p.read.clock == nil || ctx == nil || ctx.Err() != nil {
		return false
	}
	at := p.read.clock().UTC()
	if !iamValidUTC(at) || at.Before(p.last) || !at.Before(p.until) || !p.target.Approval.ValidAt(at) {
		return false
	}
	p.last = at
	return p.access.freshFor(p.target.Approval, p.access.original, p.target.Object, p.target.Content, p.access.guard, at)
}

func (p *deploymentAuditOwnerProvider) RevalidateOwner(ctx context.Context, a control.DeploymentApproval, creation control.DeploymentAuditBucketCreationEvidence, name control.AuditObjectName, content []byte) ([]byte, time.Time, error) {
	fail := func() ([]byte, time.Time, error) { return nil, time.Time{}, errDeploymentAuditOwnerInsert }
	if p == nil {
		return fail()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	prior := p.state
	p.state = "failed"
	if prior != "new" || p.read == nil || p.read.clock == nil || p.gate == nil || ctx == nil || ctx.Err() != nil || !p.runtime.matches(p.read.boundary) {
		return fail()
	}
	started := p.read.clock().UTC()
	body := bytes.Clone(content)
	owner, err := creation.ValidateOwnerIntent(a, body, started)
	if err != nil || owner.String() != name.String() {
		return fail()
	}
	bucket, err := auditSubmissionFromCreation(creation.JSON(), a, started)
	if err != nil {
		return fail()
	}
	target := sdkDeploymentAuditOwnerInsertTarget{Approval: a, Creation: creation, Bucket: bucket.original.Identity.Name, Object: name.String(), Content: body}
	if _, err := target.requestJSON(started); err != nil {
		return fail()
	}
	until := started.Add(p.read.evidenceTTL)
	if a.ValidUntil().Before(until) {
		until = a.ValidUntil()
	}
	now := p.read.clock().UTC()
	if now.Before(started) || !now.Before(until) {
		return fail()
	}
	call, cancel := context.WithTimeout(ctx, until.Sub(now))
	defer cancel()
	access, receipt, gateUntil, err := p.gate.RevalidateAuditOwner(call, a, creation, name, bytes.Clone(body))
	receipt = bytes.Clone(receipt)
	finished := p.read.clock().UTC()
	if err != nil || call.Err() != nil || finished.Before(now) || !finished.Before(until) || !iamValidUTC(gateUntil) || !finished.Before(gateUntil) || access.observedAt.Before(started) || !access.freshFor(a, bucket.original, name.String(), body, access.guard, finished) || len(receipt) == 0 || len(receipt) > 128<<10 || !json.Valid(receipt) {
		return fail()
	}
	if gateUntil.Before(until) {
		until = gateUntil
	}
	if access.validUntil.Before(until) {
		until = access.validUntil
	}
	admission, err := json.Marshal(struct {
		Schema                                string
		Scope                                 control.DeploymentOwnershipScope
		Original                              control.BucketDescriptor
		Object, ContentSHA256, CreationSHA256 string
		Access                                json.RawMessage
		Gate                                  []byte
		ValidUntil                            time.Time
	}{"DeploymentAuditOwnerProviderAdmissionV1", a.Scope(), bucket.original, name.String(), backupHash(body), backupHash(creation.JSON()), access.JSON(), receipt, until})
	if err != nil || len(admission) > 128<<10 {
		return fail()
	}
	access.document = bytes.Clone(access.document)
	access.guard.Original = bytes.Clone(access.guard.Original)
	p.target, p.access, p.admission, p.last, p.until = target, access, admission, finished, until
	if !p.fresh(call) {
		return fail()
	}
	p.state = "admitted"
	return bytes.Clone(admission), until, nil
}

func (p *deploymentAuditOwnerProvider) InsertOwner(ctx context.Context, name control.AuditObjectName, content, admission []byte) ([]byte, error) {
	if p == nil {
		return nil, errDeploymentAuditOwnerInsert
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	prior := p.state
	p.state = "failed"
	if prior != "admitted" || name.String() != p.target.Object || !bytes.Equal(content, p.target.Content) || !bytes.Equal(admission, p.admission) || len(admission) == 0 || !p.fresh(ctx) {
		return nil, errDeploymentAuditOwnerInsert
	}
	// Revalidate original opaque custody at the dispatch boundary; possession of
	// the gate's JSON or a matching saved response cannot satisfy this check.
	if _, err := p.target.requestJSON(p.last); err != nil {
		return nil, errDeploymentAuditOwnerInsert
	}
	if !p.fresh(ctx) {
		return nil, errDeploymentAuditOwnerInsert
	}
	p.dispatched = p.last
	until := p.dispatched.Add(30 * time.Second)
	if p.until.Before(until) {
		until = p.until
	}
	call, cancel := context.WithTimeout(ctx, until.Sub(p.dispatched))
	defer cancel()
	response, err := p.read.boundary.insertDeploymentAuditOwner(call, p.runtime, p.target, p.dispatched)
	p.response = bytes.Clone(response)
	p.received = p.read.clock().UTC()
	if err != nil || call.Err() != nil || p.received.Before(p.dispatched) || !p.received.Before(until) || !p.fresh(call) || p.last.Before(p.received) || len(response) == 0 || len(response) > 128<<10 {
		return bytes.Clone(p.response), errDeploymentAuditOwnerInsert
	}
	p.state = "inserted"
	return bytes.Clone(p.response), nil
}

func (p *deploymentAuditOwnerProvider) VerifyOwner(ctx context.Context, name control.AuditObjectName, content, response []byte, dispatched, received time.Time) (control.ObjectDescriptor, []byte, time.Time, error) {
	fail := func() (control.ObjectDescriptor, []byte, time.Time, error) {
		return control.ObjectDescriptor{}, nil, time.Time{}, errDeploymentAuditOwnerInsert
	}
	if p == nil {
		return fail()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	prior := p.state
	p.state = "failed"
	if prior != "inserted" || name.String() != p.target.Object || !bytes.Equal(content, p.target.Content) || !bytes.Equal(response, p.response) || !iamValidUTC(dispatched) || !iamValidUTC(received) || dispatched.After(p.dispatched) || received.Before(p.received) || received.Sub(dispatched) > 30*time.Second || !p.fresh(ctx) || received.After(p.last) {
		return fail()
	}
	call, cancel := context.WithTimeout(ctx, p.until.Sub(p.last))
	defer cancel()
	// Use our actual dispatch interval, never caller-supplied timing to widen
	// the acceptable creation window of the original provider response.
	descriptor, proof, until, err := p.read.verifyCreatedAuditOwnerReadback(call, p.runtime, p.target, p.access, bytes.Clone(p.response), p.dispatched, p.received)
	if err != nil || !p.fresh(call) || !iamValidUTC(until) || !p.last.Before(until) || len(proof) == 0 || len(proof) > 128<<10 || !json.Valid(proof) {
		return fail()
	}
	if p.until.Before(until) {
		until = p.until
	}
	p.state = "verified"
	return descriptor, bytes.Clone(proof), until, nil
}

// RevalidateElectedOwner is the control-creation provider's current read gate.
// It keeps the actual original insertion and its admission in this provider,
// checks the completed controller election, refreshes permissions/spending via
// the existing gate, then reads the exact original owner generation and content.
// It does not renew the election or authorize a control-bucket write by itself.
func (p *deploymentAuditOwnerProvider) RevalidateElectedOwner(ctx context.Context, a control.DeploymentApproval, creation control.DeploymentAuditBucketCreationEvidence, owner control.DeploymentAuditOwnerEvidence) ([]byte, time.Time, error) {
	fail := func() ([]byte, time.Time, error) { return nil, time.Time{}, errDeploymentAuditOwnerInsert }
	if p == nil {
		return fail()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	prior := p.state
	p.state = "failed"
	if prior != "verified" || p.read == nil || p.read.clock == nil || p.gate == nil || ctx == nil || ctx.Err() != nil || !p.runtime.matches(p.read.boundary) {
		return fail()
	}
	started := p.read.clock().UTC()
	if started.Before(p.last) || !a.ValidAt(started) || !bytes.Equal(a.JSON(), p.target.Approval.JSON()) || !bytes.Equal(creation.JSON(), p.target.Creation.JSON()) {
		return fail()
	}
	name, descriptor, content, err := owner.ValidateCreation(a, creation, started)
	if err != nil || name.String() != p.target.Object || !bytes.Equal(content, p.target.Content) {
		return fail()
	}
	original, err := parseDeploymentAuditOwnerSubmission(p.response, p.target, p.dispatched, p.received)
	if err != nil || descriptor != original {
		return fail()
	}
	bucket, err := auditSubmissionFromCreation(creation.JSON(), a, started)
	if err != nil {
		return fail()
	}
	until := started.Add(p.read.evidenceTTL)
	if a.ValidUntil().Before(until) {
		until = a.ValidUntil()
	}
	if p.read.evidenceTTL <= 0 || !started.Before(until) {
		return fail()
	}
	call, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	access, receipt, gateUntil, err := p.gate.RevalidateAuditOwner(call, a, creation, name, bytes.Clone(content))
	observed := p.read.clock().UTC()
	if err != nil || call.Err() != nil || observed.Before(started) || !observed.Before(until) || !iamValidUTC(gateUntil) || !observed.Before(gateUntil) || access.observedAt.Before(started) || access.guardSHA256 != p.access.guardSHA256 || !access.freshFor(a, bucket.original, name.String(), content, p.access.guard, observed) || len(receipt) == 0 || len(receipt) > 128<<10 || !json.Valid(receipt) {
		return fail()
	}
	if gateUntil.Before(until) {
		until = gateUntil
	}
	if access.validUntil.Before(until) {
		until = access.validUntil
	}
	readCtx, cancelRead := context.WithTimeout(call, until.Sub(observed))
	defer cancelRead()
	current, proof, readUntil, err := p.read.readSubmittedAuditOwner(readCtx, p.runtime, a, bucket, p.access, access, name.String(), content, bytes.Clone(p.response), p.dispatched, p.received)
	finished := p.read.clock().UTC()
	if err != nil || readCtx.Err() != nil || finished.Before(observed) || !finished.Before(until) || !iamValidUTC(readUntil) || !finished.Before(readUntil) || current != descriptor {
		return fail()
	}
	if _, _, _, err := owner.ValidateCreation(a, creation, finished); err != nil {
		return fail()
	}
	if readUntil.Before(until) {
		until = readUntil
	}
	result, err := json.Marshal(struct {
		Schema                 string
		Scope                  control.DeploymentOwnershipScope
		ElectionSHA256         string
		Gate                   []byte
		Readback               json.RawMessage
		ObservedAt, ValidUntil time.Time
	}{"DeploymentElectedAuditOwnerAdmissionV1", a.Scope(), backupHash(owner.JSON()), bytes.Clone(receipt), proof, started, until})
	if err != nil || len(result) > 512<<10 {
		return fail()
	}
	// Keep the initial admission/response intact for later revalidation. Only
	// the monotonic read boundary changes; there is no second insertion path.
	p.last = finished
	p.state = "verified"
	return result, until, nil
}
