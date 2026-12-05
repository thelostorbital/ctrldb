// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

type deploymentAuditOwnerIntent struct {
	Schema                              string
	Scope                               DeploymentOwnershipScope
	CreationSHA256                      string
	Holder                              BootstrapHolderV1
	ParticipantID                       string
	PreparedAt, AuthorizationValidUntil time.Time
}

// ValidateOwnerIntent binds an owner document to original in-process creation
// evidence and exact consent. It does not establish current provider admission,
// a live lease, or permission to write; callers must independently prove those.
func (e DeploymentAuditBucketCreationEvidence) ValidateOwnerIntent(a DeploymentApproval, content []byte, at time.Time) (AuditObjectName, error) {
	fail := func() (AuditObjectName, error) {
		return AuditObjectName{}, invalidBootstrapRecord("deployment audit owner binding invalid")
	}
	if !a.ValidAt(at) || len(e.document) == 0 || len(content) == 0 || len(content) > 128<<10 {
		return fail()
	}
	var intent deploymentAuditOwnerIntent
	if rejectDuplicateKeys(content) != nil || decodeStrictSeed(content, &intent) != nil {
		return fail()
	}
	canonical, err := json.Marshal(intent)
	if err != nil || !bytes.Equal(canonical, content) {
		return fail()
	}
	nonce, err := hex.DecodeString(intent.ParticipantID)
	if err != nil || len(nonce) != 16 || hex.EncodeToString(nonce) != intent.ParticipantID {
		return fail()
	}
	var creation struct {
		Schema       string
		Scope        DeploymentOwnershipScope
		Intent       struct{ Approval json.RawMessage }
		Verification struct{ ObservedAt time.Time }
	}
	if json.Unmarshal(e.document, &creation) != nil || creation.Schema != "DeploymentAuditBucketCreationV1" || creation.Scope != a.Scope() || !bytes.Equal(creation.Intent.Approval, a.JSON()) || !validUTC(creation.Verification.ObservedAt) {
		return fail()
	}
	digest, err := hashJSON(json.RawMessage(e.document))
	if err != nil || intent.Schema != "DeploymentAuditOwnerIntentV1" || intent.Scope != a.Scope() || intent.CreationSHA256 != digest || !validHolder(intent.Holder) || intent.Holder.Account != a.Scope().Account || intent.Holder.Impersonated != "" || !validUTC(intent.PreparedAt) || intent.PreparedAt.Before(creation.Verification.ObservedAt) || at.Before(intent.PreparedAt) || !intent.AuthorizationValidUntil.Equal(a.ValidUntil()) || !validUTC(intent.AuthorizationValidUntil) {
		return fail()
	}
	base, err := bootstrapOperationBase(a.Scope().Environment, a.Scope().OperationID)
	if err != nil {
		return fail()
	}
	return AuditObjectName{value: base + "/deployment/owner.json"}, nil
}

// A local election intent, not an elected owner or mutation capability. The
// provider must still revalidate original custody, guard, permissions, spending
// and cleanup, then conditionally create and verify the remote owner record.
// There is deliberately no constructor from saved intent or creation JSON.
type deploymentAuditOwnerPreparation struct {
	scope                  DeploymentOwnershipScope
	creationSHA256         string
	path                   string
	identity               os.FileInfo
	document               []byte
	preparedAt, validUntil time.Time
}

func (p deploymentAuditOwnerPreparation) JSON() []byte { return bytes.Clone(p.document) }

func (p deploymentAuditOwnerPreparation) validFor(s *deploymentAuditBucketStep, at time.Time) bool {
	if s == nil || p.identity == nil || len(p.document) == 0 || !s.approval.ValidAt(at) || p.scope != s.approval.Scope() || at.Before(p.preparedAt) || !at.Before(p.validUntil) || !p.validUntil.Equal(s.approval.ValidUntil()) {
		return false
	}
	return p.unchangedFor(s)
}

// Persistence of an ambiguous response still requires original local custody,
// even when the provider call exhausted its authority deadline.
func (p deploymentAuditOwnerPreparation) unchangedFor(s *deploymentAuditBucketStep) bool {
	if s == nil || p.identity == nil || len(p.document) == 0 || p.scope != s.approval.Scope() {
		return false
	}
	evidence, err := s.creationEvidence(s.approval)
	if err != nil {
		return false
	}
	hash, err := hashJSON(json.RawMessage(evidence.JSON()))
	if err != nil || hash != p.creationSHA256 {
		return false
	}
	info, err := os.Lstat(p.path)
	if err != nil || !os.SameFile(info, p.identity) {
		return false
	}
	raw, err := readPrivateFile(p.path, MaxEnvelopeBytes)
	return err == nil && bytes.Equal(raw, p.document)
}

// prepareOwner records a single fresh participant identity only after this
// process completed the exact bucket creation. File exclusivity prevents a
// second local election intent, including after an ambiguous persistence result.
// Historical creation evidence is not mistaken for current provider admission.
func (s *deploymentAuditBucketStep) prepareOwner(holder BootstrapHolderV1) (deploymentAuditOwnerPreparation, error) {
	fail := func() (deploymentAuditOwnerPreparation, error) {
		return deploymentAuditOwnerPreparation{}, invalidBootstrapRecord("deployment audit owner intent unavailable; preserve records and investigate")
	}
	if s == nil || s.clock == nil {
		return fail()
	}
	at := s.clock().UTC()
	if !s.approval.ValidAt(at) || !validHolder(holder) || holder.Account != s.approval.Scope().Account || holder.Impersonated != "" {
		return fail()
	}
	evidence, err := s.creationEvidence(s.approval)
	if err != nil {
		return fail()
	}
	var creation struct {
		Verification struct{ ObservedAt time.Time }
	}
	if json.Unmarshal(evidence.JSON(), &creation) != nil || !validUTC(creation.Verification.ObservedAt) || at.Before(creation.Verification.ObservedAt) {
		return fail()
	}
	creationHash, err := hashJSON(json.RawMessage(evidence.JSON()))
	if err != nil {
		return fail()
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return fail()
	}
	raw, err := json.Marshal(deploymentAuditOwnerIntent{"DeploymentAuditOwnerIntentV1", s.approval.Scope(), creationHash, holder, hex.EncodeToString(nonce[:]), at, s.approval.ValidUntil()})
	if err != nil {
		return fail()
	}
	path := filepath.Join(s.directory.Path(), "deployment-audit-owner-"+s.approval.Scope().OperationID+".intent.json")
	// Recheck creation custody immediately before exclusive local persistence.
	current, err := s.creationEvidence(s.approval)
	now := s.clock().UTC()
	if err != nil || !bytes.Equal(current.JSON(), evidence.JSON()) || now.Before(at) || !s.approval.ValidAt(now) {
		return fail()
	}
	if writePrivateFileExclusive(path, raw) != nil {
		return fail()
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fail()
	}
	prepared := deploymentAuditOwnerPreparation{s.approval.Scope(), creationHash, path, info, bytes.Clone(raw), at, s.approval.ValidUntil()}
	finished := s.clock().UTC()
	if finished.Before(now) || !prepared.validFor(s, finished) {
		return fail()
	}
	return prepared, nil
}
