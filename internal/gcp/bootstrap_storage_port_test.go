// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/workflow"
)

func bootstrapStoragePortFixture(
	t *testing.T,
) (bootstrap.CompiledPlan, control.BootstrapEnvelopeV2, *BootstrapStorageMutationPort, *StorageClient, *gcloudStorageFake, time.Time) {
	t.Helper()
	plan := storageFixturePlan(t)
	envelope := verifiedClaimEnvelope(t, plan)
	now := plan.Plan().CreatedAt.Add(2 * time.Minute)
	client, fake := testStorageClient(t)
	client.clock = func() time.Time { return now }
	port, err := NewBootstrapStorageMutationPort(BootstrapStorageMutationPortOptions{
		Envelope: envelope, Configuration: validHarnessConfiguration(t), Storage: client,
	})
	if err != nil {
		t.Fatalf("NewBootstrapStorageMutationPort() = %v", err)
	}
	return plan, envelope, port, client, fake, now
}

func bootstrapK1aRefs(t *testing.T, envelope control.BootstrapEnvelopeV2, at time.Time) control.K1aRequest {
	t.Helper()
	descriptor := control.ProviderObjectDescriptorV1{Generation: 1, Size: 1, CRC32C: 1, TimeCreated: at}
	ref := func(name string) control.RecordRefV1 {
		return control.RecordRefV1{Name: name, Descriptor: descriptor, RecordSHA256: strings.Repeat("a", 64)}
	}
	envelopeName, err := control.BootstrapEnvelopeObjectName(envelope.Environment, envelope.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	approvalName, err := control.BootstrapApprovalObjectName(envelope.Environment, envelope.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	planName, err := control.PlanObjectName(envelope.Environment, envelope.PlanID)
	if err != nil {
		t.Fatal(err)
	}
	first, err := workflow.DecodeJournalEntry(envelope.FirstJournalEntry)
	if err != nil {
		t.Fatal(err)
	}
	journalName, err := control.JournalEntryObjectName(envelope.Environment, first)
	if err != nil {
		t.Fatal(err)
	}
	return control.K1aRequest{
		EnvelopeRef: ref(envelopeName.String()), ApprovalRef: ref(approvalName.String()),
		PlanRef: ref(planName.String()), JournalRef: ref(journalName.String()),
	}
}

func TestBootstrapStoragePortConvergesK1aFromVerifiedClaim(t *testing.T) {
	plan, envelope, port, client, fake, now := bootstrapStoragePortFixture(t)
	preflight := verifiedClaimPreflight(t, now)
	claim := verifiedClaimForStep(t, plan, envelope, "k1a-audit-handoff", preflight)
	session, err := client.AuthorizeVerifiedClaim(claim, envelope, port.target)
	if err != nil {
		t.Fatal(err)
	}
	if err := session.CreateAuditBucket(context.Background(), port.auditIdentity()); err != nil {
		t.Fatalf("CreateAuditBucket() = %v", err)
	}

	result, err := port.ExecuteK1aAfterBucket(context.Background(), claim, bootstrapK1aRefs(t, envelope, now))
	if err != nil {
		t.Fatalf("ExecuteK1aAfterBucket() = %v", err)
	}
	if result.Resource.ResourceID != "audit-bucket" || result.Resource.Outcome != control.ResultCreated ||
		result.Resource.ProviderDescriptorSHA256 == "" {
		t.Fatalf("result = %#v", result)
	}
	state, exists, err := session.DescribeBucket(context.Background(), storageTestAudit)
	if err != nil || !exists || !exactAuditBootstrapBucket(state, port.auditIdentity()) {
		t.Fatalf("audit state = %#v, exists=%v, err=%v", state, exists, err)
	}
	if len(fake.calls) == 0 {
		t.Fatal("provider was not called")
	}
}

func TestBootstrapStoragePortCreatesAndReplaysK2(t *testing.T) {
	plan, envelope, port, _, fake, now := bootstrapStoragePortFixture(t)
	preflight := verifiedClaimPreflight(t, now)
	claim := verifiedClaimForStep(t, plan, envelope, "k2-control-bucket", preflight)

	created, err := port.ExecuteK2(context.Background(), claim, control.K2Request{})
	if err != nil {
		t.Fatalf("ExecuteK2() = %v", err)
	}
	if created.Resource.Outcome != control.ResultCreated {
		t.Fatalf("created result = %#v", created)
	}
	before := countStorageCommand(fake.calls, "storage", "buckets", "create")
	replayed, err := port.ExecuteK2(context.Background(), claim, control.K2Request{})
	if err != nil {
		t.Fatalf("replayed ExecuteK2() = %v", err)
	}
	if replayed.Resource.Outcome != control.ResultDesired || countStorageCommand(fake.calls, "storage", "buckets", "create") != before {
		t.Fatalf("replayed result = %#v; calls = %#v", replayed, fake.calls)
	}
}

func TestBootstrapStoragePortRejectsForeignK2BaselineBeforeMutation(t *testing.T) {
	plan, envelope, port, _, fake, now := bootstrapStoragePortFixture(t)
	fake.buckets[storageTestControl] = &fakeBucket{
		project: storageTestProject,
		state: map[string]any{
			"name": storageTestControl, "location": "US-CENTRAL1", "metageneration": 1,
			"creation_time": "2026-09-09T12:05:00+0000", "default_storage_class": "STANDARD",
			"uniform_bucket_level_access": false, "public_access_prevention": "enforced",
			"soft_delete_policy": map[string]any{
				"retentionDurationSeconds": controlSoftDeleteSeconds,
				"effectiveTime":            "2026-09-09T12:05:00.000000+00:00",
			},
		},
		objects: map[string]fakeStoredObject{},
	}
	claim := verifiedClaimForStep(t, plan, envelope, "k2-control-bucket", verifiedClaimPreflight(t, now))

	if _, err := port.ExecuteK2(context.Background(), claim, control.K2Request{}); err == nil {
		t.Fatal("foreign control-bucket baseline was accepted")
	}
	if countStorageCommand(fake.calls, "storage", "buckets", "update") != 0 ||
		countStorageCommand(fake.calls, "storage", "buckets", "create") != 0 {
		t.Fatalf("foreign baseline was mutated: %#v", fake.calls)
	}
}

func TestBootstrapStoragePortCreatesK2LLockThroughVerifiedSession(t *testing.T) {
	plan, envelope, port, _, _, now := bootstrapStoragePortFixture(t)
	preflight := verifiedClaimPreflight(t, now)
	k2Claim := verifiedClaimForStep(t, plan, envelope, "k2-control-bucket", preflight)
	if _, err := port.ExecuteK2(context.Background(), k2Claim, control.K2Request{}); err != nil {
		t.Fatalf("ExecuteK2() = %v", err)
	}
	k2lClaim := verifiedClaimForStep(t, plan, envelope, "k2l-bootstrap-lock", preflight)
	holder := control.BootstrapHolderV1{
		Account: storageTestAccount, WorkstationID: "ws-" + strings.Repeat("3", 32),
		Hostname: "worker.example.invalid", PID: 4242, SessionID: strings.Repeat("1", 32),
	}
	record, err := control.NewHeldLockRecordV2(
		envelope, holder, strings.Repeat("2", 32), now, plan.Binding().ValidUntil, "v0.0.0-test",
	)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := port.CreateK2LLock(context.Background(), k2lClaim, control.HeldLockCreate{Record: record})
	if err != nil {
		t.Fatalf("CreateK2LLock() = %v", err)
	}
	if handle.Record.State != control.LockStateHeld || handle.Descriptor.Generation == 0 || handle.SHA256 == "" {
		t.Fatalf("handle = %#v", handle)
	}
}

func TestBootstrapStoragePortRejectsTamperedClaimBeforeProvider(t *testing.T) {
	plan, envelope, port, _, fake, now := bootstrapStoragePortFixture(t)
	claim := verifiedClaimForStep(t, plan, envelope, "k2-control-bucket", verifiedClaimPreflight(t, now))
	claim.Bytes = append([]byte(nil), claim.Bytes...)
	claim.Bytes[0] = '['

	if _, err := port.ExecuteK2(context.Background(), claim, control.K2Request{}); err == nil {
		t.Fatal("tampered claim was accepted")
	}
	if len(fake.calls) != 0 {
		t.Fatalf("tampered claim reached provider: %#v", fake.calls)
	}
}

func TestBootstrapStoragePortRejectsMisboundK1aReferencesBeforeProvider(t *testing.T) {
	plan, envelope, port, _, fake, now := bootstrapStoragePortFixture(t)
	claim := verifiedClaimForStep(t, plan, envelope, "k1a-audit-handoff", verifiedClaimPreflight(t, now))
	request := bootstrapK1aRefs(t, envelope, now)
	request.PlanRef.Name = request.ApprovalRef.Name

	if _, err := port.ExecuteK1aAfterBucket(context.Background(), claim, request); err == nil {
		t.Fatal("misbound K1a references were accepted")
	}
	if len(fake.calls) != 0 {
		t.Fatalf("misbound references reached provider: %#v", fake.calls)
	}
}

func countStorageCommand(calls [][]string, prefix ...string) int {
	count := 0
	for _, call := range calls {
		if len(call) < len(prefix) {
			continue
		}
		match := true
		for index := range prefix {
			if call[index] != prefix[index] {
				match = false
			}
		}
		if match {
			count++
		}
	}
	return count
}
