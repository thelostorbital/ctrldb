// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

type growthIdentityPreparation struct {
	Schema                   string
	Scope                    control.DeploymentOwnershipScope
	Target                   sdkIdentityInsertTarget
	Dependencies, Permission json.RawMessage
	ValidUntil               time.Time
}
type growthIdentityProof struct {
	Schema                                       string
	Scope                                        control.DeploymentOwnershipScope
	RequestID, PreparationSHA256, ResponseSHA256 string
	Identity, Dependencies                       json.RawMessage
	DispatchedAt, ReceivedAt, ObservedAt         time.Time
}
type growthIdentityReadback struct {
	Identity provisionedIdentityWire
	Keys     []iamKeyWire
	Policy   iamPolicyWire
}

type growthBackupWriters struct {
	Home, DR IAMServiceAccountObservation
}

// originalBackupWriters recovers the two original keyless account incarnations.
// Historical creation checks cannot establish current IAM or keylessness.
func (s *diskGrowthSource) originalBackupWriters() (growthBackupWriters, error) {
	home, raw, err := s.originalBackupWriter("host-identity", nil)
	if err != nil {
		return growthBackupWriters{}, err
	}
	dr, _, err := s.originalBackupWriter("transfer-identity", raw)
	if err != nil || home.UniqueID == dr.UniqueID || home.Email == dr.Email || !s.unchanged() {
		return growthBackupWriters{}, errDiskGrowthRecovery
	}
	return growthBackupWriters{home, dr}, nil
}

func (s *diskGrowthSource) originalBackupWriter(kind string, host []byte) (IAMServiceAccountObservation, []byte, error) {
	fail := func() (IAMServiceAccountObservation, []byte, error) {
		return IAMServiceAccountObservation{}, nil, errDiskGrowthRecovery
	}
	if s == nil || (kind != "host-identity" && kind != "transfer-identity") || !s.unchanged() {
		return fail()
	}
	schema := "DeploymentHostIdentity"
	if kind == "transfer-identity" {
		schema = "DeploymentTransferIdentity"
	}
	prefix := "deployment-" + kind + "-" + s.approval.Scope().OperationID + "-" + kind
	var intent growthInstanceIntent
	var result growthCreationResult
	var attempt growthVerificationAttempt
	var verified growthCreationVerified
	if !s.read(prefix+".intent.json", &intent) || !s.read(prefix+".result.json", &result) || !s.read(prefix+".verification.json", &attempt) || !s.read(prefix+".verified.json", &verified) {
		return fail()
	}
	requests, err := s.plan.IdentityRequests(intent.DispatchedAt)
	var request provision.ResourceCreationRequest
	for _, r := range requests {
		if r.ResourceID == kind {
			request = r
		}
	}
	if err != nil || request.ResourceID != kind || !sameGrowthRecord(request, intent.Request) || intent.Schema != schema+"IntentV1" || intent.Scope != s.approval.Scope() || !diskInsertRequestID.MatchString(intent.RequestID) || !s.historicalOwner(intent.Ownership, intent.DispatchedAt) || !iamValidUTC(intent.AuthorizedUntil) || !intent.DispatchedAt.Before(intent.AuthorizedUntil) || intent.AuthorizedUntil.After(s.approval.ValidUntil()) || !storageSHA256Pattern.MatchString(intent.PriorCreationSHA256) || intent.DiskCreationSHA256 != "" {
		return fail()
	}
	if result.Schema != schema+"ResultV1" || result.RequestID != intent.RequestID || !result.TransportSucceeded || !iamValidUTC(result.ReceivedAt) || result.ReceivedAt.Before(intent.DispatchedAt) || !result.ReceivedAt.Before(intent.AuthorizedUntil) || attempt.Schema != schema+"VerificationAttemptV1" || attempt.RequestID != intent.RequestID || !attempt.Succeeded || !bytes.Equal(attempt.Evidence, verified.Proof) || !iamValidUTC(attempt.ObservedAt) || attempt.ObservedAt.Before(result.ReceivedAt) || attempt.ObservedAt.After(s.completion.CompletedAt) || verified.Schema != schema+"VerifiedV1" || verified.RequestID != intent.RequestID || !s.historicalOwner(verified.Ownership, attempt.ObservedAt) {
		return fail()
	}
	if kind == "transfer-identity" {
		hostPrefix := "deployment-host-identity-" + s.approval.Scope().OperationID + "-host-identity"
		var records []json.RawMessage
		for _, suffix := range []string{"intent", "result", "verification", "verified"} {
			raw := s.file(hostPrefix + "." + suffix + ".json")
			if len(raw) == 0 {
				return fail()
			}
			records = append(records, raw)
		}
		var hostIntent growthInstanceIntent
		evidence, e := json.Marshal(struct {
			Schema  string
			Scope   control.DeploymentOwnershipScope
			Records []json.RawMessage
		}{"DeploymentHostIdentityCreationEvidenceV1", s.approval.Scope(), records})
		if e != nil || intent.PriorCreationSHA256 != backupHash(evidence) || !canonicalGrowthRecord(records[0], &hostIntent) || !bytes.Equal(intent.ParentCreation, hostIntent.ParentCreation) {
			return fail()
		}
	}
	var prepared growthIdentityPreparation
	var proof growthIdentityProof
	target := sdkIdentityInsertTarget{s.inputs.Account, s.inputs.Project, kind, intent.RequestID, request.Body}
	if !target.valid() || !canonicalGrowthRecord(intent.Preparation, &prepared) || prepared.Schema != "DeploymentIdentityPreparationV1" || prepared.Scope != intent.Scope || !sameGrowthRecord(prepared.Target, target) || !iamValidUTC(prepared.ValidUntil) || !intent.DispatchedAt.Before(prepared.ValidUntil) || prepared.ValidUntil.After(s.approval.ValidUntil()) || !canonicalGrowthRecord(verified.Proof, &proof) || proof.Schema != "DeploymentIdentityVerifiedV1" || proof.Scope != intent.Scope || proof.RequestID != intent.RequestID || proof.PreparationSHA256 != backupHash(intent.Preparation) || proof.ResponseSHA256 != backupHash(result.Response) || proof.DispatchedAt != intent.DispatchedAt || proof.ReceivedAt != result.ReceivedAt || !iamValidUTC(proof.ObservedAt) || proof.ObservedAt.Before(result.ReceivedAt) || !proof.ObservedAt.Before(prepared.ValidUntil) || proof.ObservedAt.After(attempt.ObservedAt) || !s.historicalVerificationOwner(verified.Ownership, proof.ObservedAt) || !bytes.Equal(prepared.Dependencies, proof.Dependencies) {
		return fail()
	}
	var dependencies struct{ Address, Host json.RawMessage }
	if !canonicalGrowthRecord(proof.Dependencies, &dependencies) || len(dependencies.Address) == 0 || bytes.Equal(dependencies.Address, []byte("null")) {
		return fail()
	}
	if kind == "host-identity" {
		if len(host) != 0 || !bytes.Equal(dependencies.Host, []byte("null")) {
			return fail()
		}
	} else if len(host) == 0 || !bytes.Equal(dependencies.Host, host) {
		return fail()
	}
	original, err := parseProvisionedIdentity(result.Response, target)
	var readback growthIdentityReadback
	if err != nil || !canonicalGrowthRecord(proof.Identity, &readback) || readback.Identity != original || readback.Keys == nil || len(readback.Keys) != 0 || len(readback.Policy.Bindings) != 0 || !iamEtagPattern.MatchString(readback.Policy.Etag) || (readback.Policy.Version != 0 && readback.Policy.Version != 1 && readback.Policy.Version != 3) || !s.unchanged() {
		return fail()
	}
	return original.IAMServiceAccountObservation, bytes.Clone(proof.Identity), nil
}
