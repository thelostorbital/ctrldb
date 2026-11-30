// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"sort"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

const storageT8StateSchemaV1 = "ctrldb.ctrlboard.dev/t8-storage-state/v1"

type storageT8Evidence struct {
	stateRevision string
	observedAt    time.Time
	validUntil    time.Time
	buckets       []storageT8BucketObservation
}

type storageT8StatePayload struct {
	Schema  string                       `json:"schema"`
	Buckets []storageT8BucketObservation `json:"buckets"`
}

type storageT8BucketObservation struct {
	State    control.BucketState     `json:"state"`
	Bindings []control.BucketBinding `json:"bindings"`
}

// verifyStorageForT8 creates a read-only session from the provider-verified
// T8 claim. The session admits only bucket describe and get-IAM operations.
func (client *StorageClient) verifyStorageForT8(
	ctx context.Context,
	claim control.VerifiedPhaseClaim,
	envelope control.BootstrapEnvelopeV2,
	target StorageTarget,
	preflight observation.HarnessPreflight,
) (storageT8Evidence, error) {
	if client == nil || client.googleIdentity == nil || ctx == nil {
		return storageT8Evidence{}, storageError(StorageFailureInvalid, "T8 storage client")
	}
	execution, err := bindVerifiedClaim(claim, envelope, target.Account)
	if err != nil || execution.intent.Kind != bootstrap.IntentIsolationGate || execution.intent.StepID != "t8-isolation-gate" {
		return storageT8Evidence{}, storageError(StorageFailureUnauthorized, "T8 verified claim")
	}
	if !bootstrap.HarnessDesiredStateMatches(execution.desired, target.Configuration, target.Account) {
		return storageT8Evidence{}, storageError(StorageFailureIdentity, "T8 storage target")
	}
	now := client.clock().UTC()
	if !preflight.Exhaustive() || !observation.IsSupportedGcloudVersion(preflight.GcloudVersion()) ||
		preflight.Account() != target.Account || preflight.Project() != target.Configuration.Project() ||
		preflight.Region() != target.Configuration.Region() || preflight.Zone() != target.Configuration.Zone() ||
		preflight.Revision() != claim.Record.ObservationRevision ||
		!preflight.ObservedAt().Equal(claim.Record.ObservedAt) || !preflight.ValidUntil().Equal(claim.Record.ObservationValidUntil) ||
		!utcInstant(now) || now.Before(claim.Record.ObservedAt) || !now.Before(execution.validUntil) || !preflight.FreshAt(now) {
		return storageT8Evidence{}, storageError(StorageFailureUnauthorized, "T8 storage preflight")
	}
	buckets := make(map[string]bootstrap.DesiredResource, 2)
	for _, resource := range execution.resources {
		if resource.Kind == bootstrap.ResourceBucket {
			buckets[resource.Name] = resource
		}
	}
	if len(buckets) != 2 || buckets[target.Configuration.AuditBucket()].ID != "audit-bucket" ||
		buckets[target.Configuration.ControlBucket()].ID != "control-bucket" {
		return storageT8Evidence{}, storageError(StorageFailureUnauthorized, "T8 bucket closure")
	}
	session := &StorageSession{
		client: client, kind: bootstrap.IntentIsolationGate, account: target.Account,
		project: target.Configuration.Project(), location: target.Configuration.Region(), buckets: buckets,
		auditBucket: target.Configuration.AuditBucket(), controlBucket: target.Configuration.ControlBucket(),
		environment: target.Configuration.Environment(), policy: map[control.BucketBinding]struct{}{}, objects: map[string]struct{}{},
	}
	expected, err := storageT8ExpectedBindings(execution.desired)
	if err != nil {
		return storageT8Evidence{}, err
	}
	state := storageT8StatePayload{Schema: storageT8StateSchemaV1, Buckets: []storageT8BucketObservation{}}
	stepContext, cancel := context.WithTimeout(ctx, time.Duration(execution.intent.TimeoutSeconds)*time.Second)
	defer cancel()
	for _, identity := range []control.BucketIdentity{
		{Name: target.Configuration.AuditBucket(), Project: target.Configuration.Project(), Location: target.Configuration.Region()},
		{Name: target.Configuration.ControlBucket(), Project: target.Configuration.Project(), Location: target.Configuration.Region()},
	} {
		observed, exists, err := session.DescribeBucket(stepContext, identity.Name)
		if err != nil {
			return storageT8Evidence{}, err
		}
		if !exists || !storageT8BucketMatches(identity.Name, observed, identity, target.Configuration.ControlBucket()) {
			return storageT8Evidence{}, storageError(StorageFailureVerification, "T8 bucket state")
		}
		bindings, err := session.GetBindings(stepContext, identity)
		if err != nil {
			return storageT8Evidence{}, err
		}
		storageT8SortBindings(bindings)
		if err := storageT8ValidateBindings(identity.Name, bindings, expected, execution.desired); err != nil {
			return storageT8Evidence{}, err
		}
		state.Buckets = append(state.Buckets, storageT8BucketObservation{State: observed, Bindings: bindings})
	}
	verifiedAt := client.clock().UTC()
	validUntil := earliestVerifiedClaimDeadline(preflight.ValidUntil(), execution.validUntil)
	if !utcInstant(verifiedAt) || verifiedAt.Before(now) || !verifiedAt.Before(validUntil) || !preflight.FreshAt(verifiedAt) {
		return storageT8Evidence{}, storageError(StorageFailureUnauthorized, "T8 storage completion freshness")
	}
	revision, err := iamHashCanonical(state)
	if err != nil {
		return storageT8Evidence{}, storageError(StorageFailureVerification, "T8 storage revision")
	}
	return storageT8Evidence{
		stateRevision: revision, observedAt: now, validUntil: validUntil,
		buckets: append([]storageT8BucketObservation(nil), state.Buckets...),
	}, nil
}

func storageT8BucketMatches(name string, state control.BucketState, identity control.BucketIdentity, controlBucket string) bool {
	if name == controlBucket {
		return exactControlBootstrapBucket(state, identity)
	}
	return auditFoundationBucket(state, identity) && state.RetentionSeconds == control.AuditRetentionSeconds && state.RetentionLocked
}

func storageT8ExpectedBindings(desired bootstrap.HarnessDesiredState) (map[control.BucketBinding]struct{}, error) {
	result := make(map[control.BucketBinding]struct{})
	for _, stepID := range []string{"k3-bucket-iam", "t6-control-prefix"} {
		policy, err := control.RenderBucketPolicy(stepID, desired)
		if err != nil {
			return nil, storageError(StorageFailureUnauthorized, "T8 rendered bucket policy")
		}
		for _, binding := range policy.Bindings {
			result[binding] = struct{}{}
		}
	}
	return result, nil
}

func storageT8ValidateBindings(
	bucket string,
	actual []control.BucketBinding,
	expected map[control.BucketBinding]struct{},
	desired bootstrap.HarnessDesiredState,
) error {
	counts := make(map[control.BucketBinding]int, len(actual))
	managed := map[string]struct{}{
		"serviceAccount:" + desired.OperatorPrincipal: {}, "serviceAccount:" + desired.DestructivePrincipal: {},
		"serviceAccount:" + desired.VMPrincipal: {}, "serviceAccount:" + desired.WipePrincipal: {},
	}
	for _, binding := range actual {
		counts[binding]++
		if _, governed := managed[binding.Member]; governed {
			if _, allowed := expected[binding]; !allowed {
				return storageError(StorageFailureVerification, "T8 extra managed bucket binding")
			}
		}
	}
	for binding := range expected {
		if binding.Bucket == bucket && counts[binding] != 1 {
			return storageError(StorageFailureVerification, "T8 bucket binding absent or duplicate")
		}
	}
	return nil
}

func storageT8SortBindings(bindings []control.BucketBinding) {
	sort.Slice(bindings, func(i, j int) bool {
		left, right := bindings[i], bindings[j]
		if left.Role != right.Role {
			return left.Role < right.Role
		}
		if left.ConditionExpression != right.ConditionExpression {
			return left.ConditionExpression < right.ConditionExpression
		}
		if left.ConditionTitle != right.ConditionTitle {
			return left.ConditionTitle < right.ConditionTitle
		}
		return left.Member < right.Member
	})
}
