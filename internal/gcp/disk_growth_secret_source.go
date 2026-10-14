// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

type growthSecretTarget struct {
	Identity             EscrowSinkIdentity
	Environment, Purpose string
	Regions              []string
}
type growthSecretPreparation struct {
	Schema                   string
	Target                   sdkEscrowTarget
	Dependencies, Permission json.RawMessage
	ValidUntil               time.Time
}
type growthSecretProof struct {
	Schema, RequestID    string
	Result, Dependencies json.RawMessage
	ObservedAt           time.Time
}
type growthSecretReadback struct {
	Sink     EscrowSinkIdentity
	Metadata json.RawMessage
}

// Load before freezing the historical basis. Identity comes from the original
// successful create response and independently verified result, never a lookup.
// These records cannot renew old authority or prove current secret versions.
func (s *diskGrowthSource) originalSecrets() ([]growthSecretTarget, error) {
	fail := func() ([]growthSecretTarget, error) { return nil, errDiskGrowthSource }
	if s == nil || !s.unchanged() {
		return fail()
	}
	at := approvedAt(s.approval)
	escrow, err := s.plan.EscrowRequests(at)
	if err != nil {
		return fail()
	}
	access, err := s.plan.AccessRequests(at)
	if err != nil {
		return fail()
	}
	var targets []growthSecretTarget
	seen := map[string]bool{}
	for _, group := range [][]provision.ResourceCreationRequest{escrow, access} {
		for _, request := range group {
			if request.Collection != "secrets" {
				continue
			}
			target, err := s.originalSecret(request)
			if err != nil || seen[target.Identity.Name] {
				return fail()
			}
			seen[target.Identity.Name] = true
			targets = append(targets, target)
		}
	}
	if len(targets) < 6 || !s.unchanged() {
		return fail()
	}
	return targets, nil
}

func (s *diskGrowthSource) originalSecret(request provision.ResourceCreationRequest) (growthSecretTarget, error) {
	fail := func() (growthSecretTarget, error) { return growthSecretTarget{}, errDiskGrowthSource }
	if s == nil || !s.unchanged() || request.Collection != "secrets" || request.Project != s.inputs.Project {
		return fail()
	}
	kind := request.ResourceID
	schema := "DeploymentEscrowSecret"
	requests, err := s.plan.EscrowRequests(approvedAt(s.approval))
	if strings.HasPrefix(kind, "access-") {
		schema = "DeploymentAccessSecret"
		requests, err = s.plan.AccessRequests(approvedAt(s.approval))
	}
	matched := false
	for _, r := range requests {
		if r.ResourceID == kind && sameGrowthRecord(r, request) {
			matched = true
		}
	}
	if err != nil || !matched {
		return fail()
	}
	var body provision.EscrowSecretBody
	if json.Unmarshal(request.Body, &body) != nil {
		return fail()
	}
	var regions []string
	for _, r := range body.Secret.Replication.UserManaged.Replicas {
		regions = append(regions, r.Location)
	}
	prefix := "deployment-" + kind + "-" + s.approval.Scope().OperationID + "-" + kind
	var intent growthInstanceIntent
	var result growthCreationResult
	var attempt growthVerificationAttempt
	var verified growthCreationVerified
	if !s.read(prefix+".intent.json", &intent) || !s.read(prefix+".result.json", &result) || !s.read(prefix+".verification.json", &attempt) || !s.read(prefix+".verified.json", &verified) {
		return fail()
	}
	if intent.Schema != schema+"IntentV1" || intent.Scope != s.approval.Scope() || !sameGrowthRecord(intent.Request, request) || !diskInsertRequestID.MatchString(intent.RequestID) || !s.historicalOwner(intent.Ownership, intent.DispatchedAt) || !iamValidUTC(intent.AuthorizedUntil) || !intent.DispatchedAt.Before(intent.AuthorizedUntil) || intent.AuthorizedUntil.After(s.approval.ValidUntil()) || !storageSHA256Pattern.MatchString(intent.PriorCreationSHA256) || intent.DiskCreationSHA256 != "" {
		return fail()
	}
	if result.Schema != schema+"ResultV1" || result.RequestID != intent.RequestID || !result.TransportSucceeded || !iamValidUTC(result.ReceivedAt) || result.ReceivedAt.Before(intent.DispatchedAt) || !result.ReceivedAt.Before(intent.AuthorizedUntil) || attempt.Schema != schema+"VerificationAttemptV1" || attempt.RequestID != intent.RequestID || !attempt.Succeeded || !bytes.Equal(attempt.Evidence, verified.Proof) || !iamValidUTC(attempt.ObservedAt) || attempt.ObservedAt.Before(result.ReceivedAt) || attempt.ObservedAt.After(s.completion.CompletedAt) || verified.Schema != schema+"VerifiedV1" || verified.RequestID != intent.RequestID || !s.historicalOwner(verified.Ownership, attempt.ObservedAt) {
		return fail()
	}
	var prepared growthSecretPreparation
	var proof growthSecretProof
	want := sdkEscrowTarget{Account: s.inputs.Account, Project: s.inputs.Project, Kind: kind, RequestID: intent.RequestID, Body: request.Body}
	if !want.valid() || !canonicalGrowthRecord(intent.Preparation, &prepared) || prepared.Schema != "DeploymentEscrowPreparationV1" || !sameGrowthRecord(prepared.Target, want) || !iamValidUTC(prepared.ValidUntil) || !intent.DispatchedAt.Before(prepared.ValidUntil) || prepared.ValidUntil.After(s.approval.ValidUntil()) || !canonicalGrowthRecord(verified.Proof, &proof) || proof.Schema != "DeploymentEscrowVerifiedV1" || proof.RequestID != intent.RequestID || !iamValidUTC(proof.ObservedAt) || proof.ObservedAt.Before(result.ReceivedAt) || !proof.ObservedAt.Before(prepared.ValidUntil) || proof.ObservedAt.After(attempt.ObservedAt) || !s.historicalVerificationOwner(verified.Ownership, proof.ObservedAt) || !bytes.Equal(prepared.Dependencies, proof.Dependencies) {
		return fail()
	}
	var created struct {
		CreatedAt time.Time `json:"createTime"`
	}
	var dependencies, terminal struct{ Instance, Dependencies json.RawMessage }
	if !canonicalGrowthRecord(proof.Dependencies, &dependencies) || !canonicalGrowthRecord(s.completion.Dependencies, &terminal) || !bytes.Equal(dependencies.Instance, terminal.Instance) || len(dependencies.Dependencies) == 0 || bytes.Equal(dependencies.Dependencies, []byte("null")) {
		return fail()
	}
	if json.Unmarshal(result.Response, &created) != nil || !iamValidUTC(created.CreatedAt) || created.CreatedAt.Before(intent.DispatchedAt.Add(-5*time.Minute)) || created.CreatedAt.After(result.ReceivedAt.Add(5*time.Minute)) {
		return fail()
	}
	target := growthSecretTarget{EscrowSinkIdentity{escrowKey(kind), "projects/" + s.inputs.Project + "/secrets/" + body.SecretID, created.CreatedAt}, body.Secret.Labels["environment"], sinkPurpose(escrowKey(kind)), regions}
	metadata, err := parseHostSecretSink(result.Response, target.Identity, s.number, target.Environment, target.Purpose, target.Regions)
	var readback growthSecretReadback
	if err != nil || !canonicalGrowthRecord(proof.Result, &readback) || readback.Sink != target.Identity || !sameGrowthRecord(metadata, json.RawMessage(readback.Metadata)) || !s.unchanged() {
		return fail()
	}
	return target, nil
}
