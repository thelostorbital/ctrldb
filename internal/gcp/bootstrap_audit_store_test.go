// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

func bootstrapAuditStoreFixture(t *testing.T) (control.AuditEvidenceStore, *StorageClient, *gcloudStorageFake, *iamSimulator, *time.Time, control.BootstrapEnvelopeV2) {
	t.Helper()
	storage, fake, _, _ := recordBucketFixture(t)
	now := storageTestNow
	storage.clock = func() time.Time { return now }
	read, sdk := testReadClient(t, "valid", 5*time.Second)
	read.clock = storage.clock
	permissionAPIResponse(t, sdk, `[{"config":{"name":"policytroubleshooter.googleapis.com"},"state":"ENABLED"}]`, 0)
	plan := storagePermissionFixturePlan(t, true)
	envelope := verifiedClaimEnvelope(t, plan)
	simulator := newIAMSimulator(t)
	grants, err := bootstrapStepPermissionGrants(storageTestAccount, validHarnessConfiguration(t), plan, "bootstrap-owner-election")
	if err != nil {
		t.Fatal(err)
	}
	var probes []IAMProbe
	for _, grant := range grants {
		probes = append(probes, IAMProbe{StepID: grant.StepID, Principal: grant.Principal, Permission: grant.Permission, FullResourceName: grant.FullResourceName, ResourceName: grant.ResourceName, ResourceType: grant.ResourceType, ResourceService: grant.ResourceService, Expected: IAMDecisionGranted})
	}
	seedOracle(simulator, probes)
	iam := testIAMClient(t, simulator)
	iam.clock = storage.clock
	store, err := NewBootstrapAuditEvidenceStore(BootstrapAuditStoreOptions{Envelope: envelope, Configuration: validHarnessConfiguration(t), Read: read, IAM: iam, Storage: storage})
	if err != nil {
		t.Fatal(err)
	}
	return store, storage, fake, simulator, &now, envelope
}

func TestBootstrapAuditStoreRenewsEvidenceWithoutExtendingApproval(t *testing.T) {
	store, _, fake, iam, now, envelope := bootstrapAuditStoreFixture(t)
	name, _ := control.BootstrapClaimObjectName(envelope.Environment, envelope.OperationID, "k1a-audit-handoff", 1)
	content := []byte(`{"record":"synthetic"}`)
	if _, err := store.Create(context.Background(), name, content); err != nil {
		t.Fatal(err)
	}
	calls := len(iam.calls)
	if calls == 0 {
		t.Fatal("record write omitted exact permission proof")
	}
	if _, err := store.Read(context.Background(), name); err != nil {
		t.Fatal(err)
	}
	if len(iam.calls) != calls {
		t.Fatal("fresh proof unnecessarily repeated")
	}
	*now = now.Add(6 * time.Minute)
	if _, err := store.Read(context.Background(), name); err != nil {
		t.Fatal(err)
	}
	if len(iam.calls) != 2*calls {
		t.Fatal("expired proof was retained")
	}
	*now = envelope.Approval.ValidUntil
	before := len(fake.argv())
	calls = len(iam.calls)
	if _, err := store.Create(context.Background(), name, content); err == nil {
		t.Fatal("expired approval accepted")
	}
	if len(fake.argv()) != before || len(iam.calls) != calls {
		t.Fatal("expired approval reached provider")
	}
}

func TestBootstrapAuditStoreRejectsForeignLineageBeforeProvider(t *testing.T) {
	store, _, fake, iam, _, envelope := bootstrapAuditStoreFixture(t)
	names := []control.AuditObjectName{}
	foreign, _ := control.BootstrapClaimObjectName(envelope.Environment, "op-ffffffffffffffff", "k1a-audit-handoff", 1)
	names = append(names, foreign)
	foreign, _ = control.PlanObjectName(envelope.Environment, "plan-ffffffffffffffff")
	names = append(names, foreign)
	foreign, _ = control.BootstrapClaimObjectName("other-environment", envelope.OperationID, "k1a-audit-handoff", 1)
	names = append(names, foreign)
	before := len(fake.argv())
	for _, name := range names {
		if _, err := store.Create(context.Background(), name, []byte(`{}`)); err == nil {
			t.Fatal("foreign write accepted")
		}
		if _, err := store.Read(context.Background(), name); err == nil {
			t.Fatal("foreign read accepted")
		}
	}
	prefix, _ := control.BootstrapClaimsPrefix(envelope.Environment, "op-ffffffffffffffff")
	if _, err := store.List(context.Background(), prefix); err == nil {
		t.Fatal("foreign listing accepted")
	}
	if len(fake.argv()) != before || len(iam.calls) != 0 {
		t.Fatal("foreign lineage reached provider")
	}
}

func TestBootstrapAuditStoreStopsOnPermissionRenewalFailure(t *testing.T) {
	store, _, fake, iam, now, envelope := bootstrapAuditStoreFixture(t)
	name, _ := control.BootstrapOwnerObjectName(envelope.Environment, envelope.OperationID, 1)
	if _, err := store.Create(context.Background(), name, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(6 * time.Minute)
	iam.failCommand = "policy-intelligence troubleshoot-policy iam"
	before := len(fake.argv())
	name, _ = control.BootstrapHeartbeatObjectName(envelope.Environment, envelope.OperationID, 1, 1)
	if _, err := store.Create(context.Background(), name, []byte(`{}`)); err == nil {
		t.Fatal("permission failure allowed record write")
	}
	if len(fake.argv()) != before {
		t.Fatal("permission failure reached record provider")
	}
}

func TestBootstrapAuditStoreConcurrentReadersAndCanceledWrite(t *testing.T) {
	store, _, fake, iam, _, envelope := bootstrapAuditStoreFixture(t)
	name, _ := control.BootstrapOwnerObjectName(envelope.Environment, envelope.OperationID, 1)
	if _, err := store.Create(context.Background(), name, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	calls := len(iam.calls)
	var workers sync.WaitGroup
	for index := 0; index < 4; index++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			if _, err := store.Read(context.Background(), name); err != nil {
				t.Error(err)
			}
		}()
	}
	workers.Wait()
	if len(iam.calls) != calls {
		t.Fatal("concurrent readers refreshed valid proof")
	}
	before := len(fake.argv())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := store.Create(ctx, name, []byte(`{}`)); err == nil {
		t.Fatal("canceled write admitted")
	}
	if len(fake.argv()) != before {
		t.Fatal("canceled write reached provider")
	}
}
