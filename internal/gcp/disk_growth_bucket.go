// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

type growthBackupPreparation struct {
	Schema                   string
	Target                   sdkBackupStorageTarget
	Dependencies, Permission json.RawMessage
	ValidUntil               time.Time
}

type growthBackupProof struct {
	Schema, RequestID    string
	Result, Dependencies json.RawMessage
	ObservedAt           time.Time
}

type growthBackupResult struct {
	Bucket   control.BucketDescriptor
	Settings json.RawMessage
}

// The dependency snapshot may include changing NAT allocations. Bind the
// original VM projection without requiring volatile allocations to equal those
// recorded at the end of provisioning.
func growthBackupHostMatches(raw, completed []byte) bool {
	var got, want struct{ Instance, Dependencies json.RawMessage }
	return canonicalGrowthRecord(raw, &got) && canonicalGrowthRecord(completed, &want) && len(got.Instance) != 0 && bytes.Equal(got.Instance, want.Instance)
}

// originalBackupBucket reads original creation evidence, not a status summary.
// It only supplies an identity for fresh provider reads. Current protection,
// writer permissions and backup availability require separate observations.
func (s *diskGrowthSource) originalBackupBucket(kind string) (control.BucketDescriptor, error) {
	fail := func() (control.BucketDescriptor, error) {
		return control.BucketDescriptor{}, fmt.Errorf("%w: original protected bucket", errDiskGrowthRecovery)
	}
	if s == nil || (kind != "backup" && kind != "dr-backup") || !s.unchanged() {
		return fail()
	}
	prefix := "deployment-" + kind + "-" + s.approval.Scope().OperationID + "-" + kind
	// The router uses the same intent envelope for VM and backup resources.
	var intent growthInstanceIntent
	var result growthCreationResult
	var attempt growthVerificationAttempt
	var verified growthCreationVerified
	if !s.read(prefix+".intent.json", &intent) || !s.read(prefix+".result.json", &result) || !s.read(prefix+".verification.json", &attempt) || !s.read(prefix+".verified.json", &verified) {
		return fail()
	}
	requests, err := s.plan.BackupStorageRequests(intent.DispatchedAt)
	var request provision.ResourceCreationRequest
	for _, r := range requests {
		if r.ResourceID == kind {
			request = r
		}
	}
	if err != nil || request.ResourceID != kind || !sameGrowthRecord(request, intent.Request) || intent.Schema != "DeploymentBackupStorageIntentV1" || intent.Scope != s.approval.Scope() || !diskInsertRequestID.MatchString(intent.RequestID) || !s.historicalOwner(intent.Ownership, intent.DispatchedAt) || !iamValidUTC(intent.AuthorizedUntil) || !intent.DispatchedAt.Before(intent.AuthorizedUntil) || intent.AuthorizedUntil.After(s.approval.ValidUntil()) || !storageSHA256Pattern.MatchString(intent.PriorCreationSHA256) || intent.DiskCreationSHA256 != "" {
		return fail()
	}
	if result.Schema != "DeploymentBackupStorageResultV1" || result.RequestID != intent.RequestID || !result.TransportSucceeded || !iamValidUTC(result.ReceivedAt) || result.ReceivedAt.Before(intent.DispatchedAt) || !result.ReceivedAt.Before(intent.AuthorizedUntil) || attempt.Schema != "DeploymentBackupStorageVerificationAttemptV1" || attempt.RequestID != intent.RequestID || !attempt.Succeeded || !bytes.Equal(attempt.Evidence, verified.Proof) || !iamValidUTC(attempt.ObservedAt) || attempt.ObservedAt.Before(result.ReceivedAt) || attempt.ObservedAt.After(s.completion.CompletedAt) || verified.Schema != "DeploymentBackupStorageVerifiedV1" || verified.RequestID != intent.RequestID || !s.historicalOwner(verified.Ownership, attempt.ObservedAt) {
		return fail()
	}
	var preparation growthBackupPreparation
	var proof growthBackupProof
	var observed growthBackupResult
	var settings struct{ Settings string }
	want := sdkBackupStorageTarget{Account: s.inputs.Account, Project: s.inputs.Project, Kind: kind, RequestID: intent.RequestID, Body: request.Body}
	if !canonicalGrowthRecord(intent.Preparation, &preparation) || preparation.Schema != "DeploymentBackupStoragePreparationV1" || !preparation.Target.valid() || !sameGrowthRecord(preparation.Target, want) || !intent.DispatchedAt.Before(preparation.ValidUntil) || preparation.ValidUntil.After(s.approval.ValidUntil()) || !canonicalGrowthRecord(verified.Proof, &proof) || proof.Schema != "DeploymentBackupStorageVerifiedV1" || proof.RequestID != intent.RequestID || proof.ObservedAt.Before(result.ReceivedAt) || proof.ObservedAt.After(attempt.ObservedAt) || !s.historicalVerificationOwner(verified.Ownership, proof.ObservedAt) || !growthBackupHostMatches(preparation.Dependencies, s.completion.Dependencies) || !growthBackupHostMatches(proof.Dependencies, s.completion.Dependencies) || !canonicalGrowthRecord(proof.Result, &observed) || !canonicalGrowthRecord(observed.Settings, &settings) || !storageSHA256Pattern.MatchString(settings.Settings) {
		return fail()
	}
	if !iamValidUTC(preparation.ValidUntil) || !iamValidUTC(proof.ObservedAt) {
		return fail()
	}
	var body provision.BackupBucketBody
	var created backupBucketWire
	if !canonicalGrowthRecord(request.Body, &body) || decodeNetworkProviderJSON(result.Response, &created) != nil || !backupBucketExactKeys(result.Response) {
		return fail()
	}
	generation, err := strconv.ParseInt(created.Generation.String(), 10, 64)
	at, timeErr := time.Parse(time.RFC3339Nano, created.TimeCreated)
	if err != nil || generation <= 0 || strconv.FormatInt(generation, 10) != created.Generation.String() || timeErr != nil || !iamValidUTC(at) || at.Before(intent.DispatchedAt.Add(-5*time.Minute)) || at.After(result.ReceivedAt.Add(5*time.Minute)) || created.ProjectNumber.String() != s.number || created.Name != body.Name || strings.ToLower(created.Location) != body.Location {
		return fail()
	}
	expected := control.BucketDescriptor{Generation: generation, Identity: control.BucketIdentity{Name: body.Name, Project: s.inputs.Project, Location: body.Location}, TimeCreated: at}
	if observed.Bucket != expected || !s.unchanged() {
		return fail()
	}
	return expected, nil
}
