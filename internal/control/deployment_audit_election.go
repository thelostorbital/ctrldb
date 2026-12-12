// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"time"
)

// Private until the concrete production gate establishes original bucket
// custody/protection, exact permissions, spending and cleanup. InsertOwner must
// use a generation-zero precondition and preserve original/partial response.
// VerifyOwner must recheck original bucket identity and the exact generation,
// content and metadata from that response. A matching existing object is never
// adopted, and a saved receipt never substitutes for current admission.
type deploymentAuditOwnerProvider interface {
	RevalidateOwner(context.Context, DeploymentApproval, DeploymentAuditBucketCreationEvidence, AuditObjectName, []byte) ([]byte, time.Time, error)
	InsertOwner(context.Context, AuditObjectName, []byte, []byte) ([]byte, error)
	VerifyOwner(context.Context, AuditObjectName, []byte, []byte, time.Time, time.Time) (ObjectDescriptor, []byte, time.Time, error)
}

// An in-process election result, not a live lease or permission for the next
// step. Consumers must independently revalidate this original owner generation.
type DeploymentAuditOwnerEvidence struct {
	document []byte
	source   *deploymentAuditBucketStep
	prepared deploymentAuditOwnerPreparation
	records  map[string]deploymentAdmissionFile
}

func (e DeploymentAuditOwnerEvidence) JSON() []byte { return bytes.Clone(e.document) }

// ValidateCreation checks original local custody, including the election's
// durable response and completion record. It does not refresh provider state:
// the next provider must read the exact owner generation before dispatch.
// Saved JSON cannot reconstruct this evidence.
func (e DeploymentAuditOwnerEvidence) ValidateCreation(a DeploymentApproval, creation DeploymentAuditBucketCreationEvidence, at time.Time) (AuditObjectName, ObjectDescriptor, []byte, error) {
	fail := func() (AuditObjectName, ObjectDescriptor, []byte, error) {
		return AuditObjectName{}, ObjectDescriptor{}, nil, invalidBootstrapRecord("deployment audit owner custody unavailable")
	}
	if e.source == nil || len(e.document) == 0 || len(e.records) != 4 || !e.prepared.validFor(e.source, at) || !bytes.Equal(a.JSON(), e.source.approval.JSON()) {
		return fail()
	}
	original, err := e.source.creationEvidence(a)
	if err != nil || !bytes.Equal(original.JSON(), creation.JSON()) {
		return fail()
	}
	for path, record := range e.records {
		info, err := os.Lstat(path)
		if err != nil || !os.SameFile(info, record.identity) {
			return fail()
		}
		raw, err := readPrivateFile(path, MaxEnvelopeBytes)
		if err != nil || !bytes.Equal(raw, record.data) {
			return fail()
		}
	}
	if !bytes.Equal(e.records[e.prepared.path+".verified"].data, e.document) {
		return fail()
	}
	var verified struct {
		Name       string
		Intent     json.RawMessage
		Descriptor ObjectDescriptor
	}
	if json.Unmarshal(e.document, &verified) != nil || !bytes.Equal(verified.Intent, e.prepared.JSON()) || !verified.Descriptor.MatchesContent(verified.Intent) {
		return fail()
	}
	name, err := creation.ValidateOwnerIntent(a, verified.Intent, at)
	if err != nil || name.String() != verified.Name {
		return fail()
	}
	return name, verified.Descriptor, bytes.Clone(verified.Intent), nil
}

// electOwner consumes the local preparation by an exclusive durable attempt
// before invoking any provider method. Cancellation, ambiguous dispatch and
// persistence failure never cause retry, adoption, deletion or lock release.
func (s *deploymentAuditBucketStep) electOwner(ctx context.Context, p deploymentAuditOwnerPreparation, provider deploymentAuditOwnerProvider) (DeploymentAuditOwnerEvidence, error) {
	fail := func(cause error) (DeploymentAuditOwnerEvidence, error) {
		return DeploymentAuditOwnerEvidence{}, preserveDeploymentResponse(invalidBootstrapRecord("deployment audit election incomplete; preserve records and investigate"), cause)
	}
	if s == nil || s.clock == nil || ctx == nil || ctx.Err() != nil || provider == nil {
		return fail(nil)
	}
	started := s.clock().UTC()
	if !p.validFor(s, started) {
		return fail(nil)
	}
	creation, err := s.creationEvidence(s.approval)
	if err != nil {
		return fail(err)
	}
	name, err := creation.ValidateOwnerIntent(s.approval, p.JSON(), started)
	if err != nil {
		return fail(err)
	}
	until := p.validUntil
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	last := started
	records := map[string]deploymentAdmissionFile{}
	unchanged := func() bool {
		if !p.unchangedFor(s) {
			return false
		}
		for path, record := range records {
			info, err := os.Lstat(path)
			if err != nil || !os.SameFile(info, record.identity) {
				return false
			}
			raw, err := readPrivateFile(path, MaxEnvelopeBytes)
			if err != nil || !bytes.Equal(raw, record.data) {
				return false
			}
		}
		return true
	}
	fresh := func() bool {
		at := s.clock().UTC()
		ok := ctx.Err() == nil && !at.Before(last) && at.Before(until) && p.validFor(s, at) && unchanged()
		last = at
		return ok
	}
	write := func(kind string, value any) error {
		if !fresh() {
			return ErrInvalidStateFile
		}
		raw, err := json.Marshal(value)
		if err != nil || len(raw) > MaxEnvelopeBytes {
			return ErrInvalidStateFile
		}
		path := p.path + "." + kind
		if err := writePrivateFileExclusive(path, raw); err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		records[path] = deploymentAdmissionFile{bytes.Clone(raw), info}
		if !fresh() {
			return ErrInvalidStateFile
		}
		return nil
	}
	// Any prior sidecar blocks this attempt before provider access.
	for _, kind := range []string{"attempt", "admission", "response", "verified"} {
		if _, err := os.Lstat(p.path + "." + kind); !os.IsNotExist(err) {
			return fail(nil)
		}
	}
	if err := write("attempt", struct {
		Schema, Name string
		Intent       json.RawMessage
		At           time.Time
	}{"DeploymentAuditOwnerAttemptV1", name.String(), p.JSON(), started}); err != nil {
		return fail(err)
	}
	admission, admittedUntil, err := provider.RevalidateOwner(ctx, s.approval, creation, name, p.JSON())
	admission = bytes.Clone(admission)
	if err != nil || !fresh() || !validUTC(admittedUntil) || !last.Before(admittedUntil) || len(admission) == 0 || len(admission) > 128<<10 || !json.Valid(admission) {
		return fail(err)
	}
	if admittedUntil.Before(until) {
		until = admittedUntil
	}
	if err := write("admission", struct {
		Schema     string
		Evidence   []byte
		ValidUntil time.Time
	}{"DeploymentAuditOwnerAdmissionV1", admission, until}); err != nil {
		return fail(err)
	}
	if !fresh() {
		return fail(nil)
	}
	dispatched := last
	dispatchUntil := dispatched.Add(30 * time.Second)
	if until.Before(dispatchUntil) {
		dispatchUntil = until
	}
	call, cancelCall := context.WithTimeout(ctx, dispatchUntil.Sub(dispatched))
	response, insertErr := provider.InsertOwner(call, name, p.JSON(), bytes.Clone(admission))
	response = bytes.Clone(response)
	canceled := call.Err() != nil
	cancelCall()
	received := s.clock().UTC()
	// Record the direct response even on cancellation/expiry. Ordinary write()
	// requires fresh authority, which an ambiguous dispatched call may have lost.
	result, encodeErr := json.Marshal(struct {
		Schema                   string
		Response                 []byte
		Succeeded                bool
		DispatchedAt, ReceivedAt time.Time
	}{"DeploymentAuditOwnerResponseV1", response, insertErr == nil, dispatched, received})
	resultPath := p.path + ".response"
	persistErr := ErrInvalidStateFile
	if encodeErr == nil && len(result) <= MaxEnvelopeBytes && unchanged() {
		persistErr = writePrivateFileExclusive(resultPath, result)
	}
	failure := &deploymentResponseError{safe: ErrInvalidStateFile, response: response}
	if persistErr != nil || insertErr != nil || canceled || received.Before(dispatched) || !fresh() || last.Before(received) || len(response) == 0 || len(response) > 128<<10 {
		return fail(failure)
	}
	info, err := os.Lstat(resultPath)
	if err != nil {
		return fail(failure)
	}
	records[resultPath] = deploymentAdmissionFile{bytes.Clone(result), info}
	if !fresh() {
		return fail(failure)
	}
	call, cancelCall = context.WithTimeout(ctx, until.Sub(last))
	descriptor, proof, verifiedUntil, verifyErr := provider.VerifyOwner(call, name, p.JSON(), bytes.Clone(response), dispatched, received)
	proof = bytes.Clone(proof)
	canceled = call.Err() != nil
	cancelCall()
	if verifyErr != nil || canceled || !fresh() || !validUTC(verifiedUntil) || !last.Before(verifiedUntil) || len(proof) == 0 || len(proof) > 128<<10 || !json.Valid(proof) || !descriptor.MatchesContent(p.document) || descriptor.TimeCreated.Before(dispatched) || descriptor.TimeCreated.After(received) {
		return fail(failure)
	}
	if verifiedUntil.Before(until) {
		until = verifiedUntil
	}
	verified := struct {
		Schema, Name string
		Scope        DeploymentOwnershipScope
		Intent       json.RawMessage
		Descriptor   ObjectDescriptor
		Proof        []byte
		ValidUntil   time.Time
	}{"DeploymentAuditOwnerVerifiedV1", name.String(), p.scope, p.JSON(), descriptor, proof, until}
	if err := write("verified", verified); err != nil {
		return fail(failure)
	}
	if !fresh() {
		return fail(failure)
	}
	raw, err := json.Marshal(verified)
	if err != nil {
		return fail(failure)
	}
	return DeploymentAuditOwnerEvidence{document: raw, source: s, prepared: p, records: records}, nil
}
