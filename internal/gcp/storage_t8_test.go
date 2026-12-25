// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

type storageT8Fixture struct {
	client    *StorageClient
	fake      *gcloudStorageFake
	target    StorageTarget
	preflight observation.HarnessPreflight
	claim     control.VerifiedPhaseClaim
	envelope  control.BootstrapEnvelopeV2
}

func prepareStorageT8(t *testing.T) storageT8Fixture {
	t.Helper()
	plan := storageFixturePlan(t)
	envelope := verifiedClaimEnvelope(t, plan)
	now := plan.Plan().CreatedAt.Add(2 * time.Minute)
	configuration := validHarnessConfiguration(t)
	client, fake := testStorageClient(t)
	client.clock = func() time.Time { return now }
	audit := &fakeBucket{project: storageTestProject, objects: map[string]fakeStoredObject{}, state: map[string]any{
		"name": storageTestAudit, "location": "US-CENTRAL1", "generation": int64(1700000000000000001), "metageneration": 7,
		"creation_time": "2026-09-09T12:05:00+0000", "default_storage_class": "STANDARD",
		"uniform_bucket_level_access": true, "public_access_prevention": "enforced", "versioning_enabled": true,
		"retention_period": control.AuditRetentionSeconds, "retention_policy_is_locked": true,
		"lifecycle_config": map[string]any{"rule": []any{map[string]any{
			"action":    map[string]any{"type": "SetStorageClass", "storageClass": "ARCHIVE"},
			"condition": map[string]any{"age": control.AuditArchiveAfterDays},
		}}},
	}}
	controlBucket := &fakeBucket{project: storageTestProject, objects: map[string]fakeStoredObject{}, state: map[string]any{
		"name": storageTestControl, "location": "US-CENTRAL1", "generation": int64(1700000000000000001), "metageneration": 5,
		"creation_time": "2026-09-09T12:05:00+0000", "default_storage_class": "STANDARD",
		"uniform_bucket_level_access": true, "public_access_prevention": "enforced", "versioning_enabled": true,
		"soft_delete_policy": map[string]any{"retentionDurationSeconds": controlSoftDeleteSeconds, "effectiveTime": "2026-09-09T12:05:00+0000"},
	}}
	for _, stepID := range []string{"k3-bucket-iam", "t6-control-prefix"} {
		policy, err := control.RenderBucketPolicy(stepID, plan.DesiredState())
		if err != nil {
			t.Fatal(err)
		}
		for _, binding := range policy.Bindings {
			if binding.Bucket == storageTestAudit {
				audit.bindings = append(audit.bindings, binding)
			} else {
				controlBucket.bindings = append(controlBucket.bindings, binding)
			}
		}
	}
	fake.buckets[storageTestAudit], fake.buckets[storageTestControl] = audit, controlBucket
	preflight := verifiedClaimPreflight(t, now)
	return storageT8Fixture{
		client: client, fake: fake, target: StorageTarget{Account: storageTestAccount, Configuration: configuration},
		preflight: preflight, claim: verifiedClaimForStep(t, plan, envelope, "t8-isolation-gate", preflight), envelope: envelope,
	}
}

func TestStorageT8ReobservesExactBucketsAndManagedBindingsWithoutMutation(t *testing.T) {
	fixture := prepareStorageT8(t)
	fixture.fake.buckets[storageTestControl].bindings = append(fixture.fake.buckets[storageTestControl].bindings, control.BucketBinding{
		Bucket: storageTestControl, Role: "roles/storage.objectViewer", Member: "user:auditor@example.invalid",
	})
	evidence, err := fixture.client.verifyStorageForT8(context.Background(), fixture.claim, fixture.envelope, fixture.target, fixture.preflight)
	if err != nil {
		t.Fatalf("verifyStorageForT8() = %v", err)
	}
	if !storageSHA256Pattern.MatchString(evidence.stateRevision) || len(evidence.buckets) != 2 ||
		evidence.observedAt != fixture.client.clock() || !evidence.validUntil.Equal(fixture.preflight.ValidUntil()) {
		t.Fatalf("T8 storage evidence = %#v", evidence)
	}
	for _, call := range fixture.fake.argv() {
		for _, forbidden := range []string{" create ", " update ", " add-iam-policy-binding ", " remove-iam-policy-binding ", " cp "} {
			if strings.Contains(" "+call+" ", forbidden) {
				t.Fatalf("T8 storage mutation = %q", call)
			}
		}
	}
}

func TestStorageT8RejectsBucketAndManagedIAMDriftWithoutMutation(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*storageT8Fixture)
	}{
		{name: "audit retention unlocked", mutate: func(f *storageT8Fixture) {
			f.fake.buckets[storageTestAudit].state["retention_policy_is_locked"] = false
		}},
		{name: "control versioning disabled", mutate: func(f *storageT8Fixture) {
			f.fake.buckets[storageTestControl].state["versioning_enabled"] = false
		}},
		{name: "missing managed binding", mutate: func(f *storageT8Fixture) {
			f.fake.buckets[storageTestControl].bindings = f.fake.buckets[storageTestControl].bindings[1:]
		}},
		{name: "extra managed binding", mutate: func(f *storageT8Fixture) {
			f.fake.buckets[storageTestControl].bindings = append(f.fake.buckets[storageTestControl].bindings, control.BucketBinding{
				Bucket: storageTestControl, Role: "roles/storage.objectViewer",
				Member: "serviceAccount:" + f.target.Configuration.OperatorPrincipal(),
			})
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := prepareStorageT8(t)
			test.mutate(&fixture)
			if _, err := fixture.client.verifyStorageForT8(context.Background(), fixture.claim, fixture.envelope, fixture.target, fixture.preflight); err == nil {
				t.Fatal("storage drift was accepted")
			}
			for _, call := range fixture.fake.argv() {
				if strings.Contains(" "+call+" ", " update ") || strings.Contains(" "+call+" ", " add-iam-policy-binding ") {
					t.Fatalf("drift path mutated storage: %q", call)
				}
			}
		})
	}
}

func TestStorageT8RejectsUnverifiedClaimBeforeReads(t *testing.T) {
	fixture := prepareStorageT8(t)
	fixture.claim.Bytes = append([]byte(nil), fixture.claim.Bytes...)
	fixture.claim.Bytes[0] = '['
	if _, err := fixture.client.verifyStorageForT8(context.Background(), fixture.claim, fixture.envelope, fixture.target, fixture.preflight); err == nil || len(fixture.fake.calls) != 0 {
		t.Fatalf("tampered claim error/calls = %v/%d", err, len(fixture.fake.calls))
	}
}
