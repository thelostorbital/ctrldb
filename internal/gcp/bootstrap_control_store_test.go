// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

func bootstrapControlStoreFixture(t *testing.T) (control.ControlStore, *StorageClient, *gcloudStorageFake, *iamSimulator, *time.Time, control.BootstrapEnvelopeV2) {
	t.Helper()
	storage, fake := testStorageClient(t)
	session, err := storage.Authorize(validStorageAuthorization("k2-control-bucket"), storageIntent("k2-control-bucket", bootstrap.IntentControlBucket, "control-bucket"), []bootstrap.DesiredResource{storageResource("control-bucket", storageTestControl)}, storageTarget(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := session.CreateControlBucket(context.Background(), controlIdentity()); err != nil {
		t.Fatal(err)
	}
	now := storageTestNow
	storage.clock = func() time.Time { return now }
	read, sdk := testReadClient(t, "valid", 5*time.Second)
	read.clock = storage.clock
	permissionAPIResponse(t, sdk, `[{"config":{"name":"policytroubleshooter.googleapis.com"},"state":"ENABLED"}]`, 0)
	plan := storagePermissionFixturePlan(t, true)
	envelope := verifiedClaimEnvelope(t, plan)
	simulator := newIAMSimulator(t)
	var probes []IAMProbe
	for _, step := range []string{"k2l-bootstrap-lock", "k2h-lock-adoption", "k4-seed-control", "k5-lock-continuity"} {
		grants, err := bootstrapStepPermissionGrants(storageTestAccount, validHarnessConfiguration(t), plan, step)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range grants {
			probes = append(probes, IAMProbe{StepID: r.StepID, Principal: r.Principal, Permission: r.Permission, FullResourceName: r.FullResourceName, ResourceName: r.ResourceName, ResourceType: r.ResourceType, ResourceService: r.ResourceService, Expected: IAMDecisionGranted})
		}
	}
	seedOracle(simulator, probes)
	iam := testIAMClient(t, simulator)
	iam.clock = storage.clock
	store, err := NewBootstrapControlStore(BootstrapControlStoreOptions{Envelope: envelope, Configuration: validHarnessConfiguration(t), Read: read, IAM: iam, Storage: storage})
	if err != nil {
		t.Fatal(err)
	}
	return store, storage, fake, simulator, &now, envelope
}

func TestBootstrapControlStoreCASAndFreshEvidence(t *testing.T) {
	store, _, _, iam, now, envelope := bootstrapControlStoreFixture(t)
	lock, _ := control.LockObjectName(envelope.Environment)
	initial, err := store.Create(context.Background(), lock, []byte(`{"revision":1}`))
	if err != nil {
		t.Fatal(err)
	}
	next, err := store.CompareAndSwap(context.Background(), lock, initial.Generation, []byte(`{"revision":2}`))
	if err != nil || next.Generation <= initial.Generation {
		t.Fatal(next, err)
	}
	if _, err := store.CompareAndSwap(context.Background(), lock, initial.Generation, []byte(`{"revision":3}`)); !errors.Is(err, control.ErrPreconditionFailed) {
		t.Fatal("stale generation was not refused", err)
	}
	observed, err := store.Read(context.Background(), lock)
	if err != nil || observed.Descriptor.Generation != next.Generation {
		t.Fatal("current generation lost", err)
	}
	calls := len(iam.calls)
	*now = now.Add(6 * time.Minute)
	if _, err := store.CompareAndSwap(context.Background(), lock, next.Generation, []byte(`{"revision":3}`)); err != nil {
		t.Fatal(err)
	}
	if len(iam.calls) <= calls {
		t.Fatal("retained expired record authorization")
	}
	pending := control.HarnessStateObjectName()
	p, err := store.Create(context.Background(), pending, []byte(`{"revision":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CompareAndSwap(context.Background(), pending, p.Generation, []byte(`{"revision":2}`)); err != nil {
		t.Fatal(err)
	}
}

func TestBootstrapControlStoreRejectsForeignOrUnapprovedChanges(t *testing.T) {
	store, _, fake, iam, _, envelope := bootstrapControlStoreFixture(t)
	foreign, _ := control.LockObjectName("other-environment")
	policy, _ := control.ApprovedPolicyObjectName(envelope.Environment)
	adoption, _ := control.AdoptionObjectName(envelope.Environment)
	before := len(fake.argv())
	if _, err := store.Create(context.Background(), foreign, []byte(`{}`)); err == nil {
		t.Fatal("foreign lock admitted")
	}
	for _, name := range []control.ControlObjectName{foreign, policy, adoption} {
		if _, err := store.CompareAndSwap(context.Background(), name, 1, []byte(`{}`)); err == nil {
			t.Fatal("unapproved replacement admitted")
		}
	}
	if _, err := store.CompareAndSwap(context.Background(), control.HarnessStateObjectName(), 0, []byte(`{}`)); err == nil {
		t.Fatal("unconditional replacement admitted")
	}
	if len(fake.argv()) != before || len(iam.calls) != 0 {
		t.Fatal("rejected record reached provider")
	}
}

func TestBootstrapControlStoreStopsAtApprovalExpiryOrBucketReplacement(t *testing.T) {
	for _, fault := range []string{"expired", "replaced", "canceled", "permission denied"} {
		t.Run(fault, func(t *testing.T) {
			store, _, fake, iam, now, envelope := bootstrapControlStoreFixture(t)
			lock, _ := control.LockObjectName(envelope.Environment)
			initial, err := store.Create(context.Background(), lock, []byte(`{"revision":1}`))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "expired":
				*now = envelope.Approval.ValidUntil
			case "replaced":
				fake.buckets[storageTestControl].state["generation"] = int64(1700000000000000002)
			case "canceled":
				cancel()
			case "permission denied":
				iam.failCommand = "policy-intelligence troubleshoot-policy iam"
			}
			before := len(fake.argv())
			if _, err := store.CompareAndSwap(ctx, lock, initial.Generation, []byte(`{"revision":2}`)); err == nil {
				t.Fatal("unsafe replacement admitted")
			}
			for _, call := range fake.argv()[before:] {
				if strings.HasPrefix(call, "storage cp ") {
					t.Fatal("rejected replacement reached upload")
				}
			}
		})
	}
}

func TestBootstrapControlStoreConcurrentCASHasOneWinner(t *testing.T) {
	store, _, _, _, _, envelope := bootstrapControlStoreFixture(t)
	lock, _ := control.LockObjectName(envelope.Environment)
	original, err := store.Create(context.Background(), lock, []byte(`{"revision":1}`))
	if err != nil {
		t.Fatal(err)
	}
	results := make(chan error, 2)
	for index := 0; index < 2; index++ {
		go func() {
			_, err := store.CompareAndSwap(context.Background(), lock, original.Generation, []byte(`{"revision":2}`))
			results <- err
		}()
	}
	successes, conflicts := 0, 0
	for index := 0; index < 2; index++ {
		err := <-results
		switch {
		case err == nil:
			successes++
		case errors.Is(err, control.ErrPreconditionFailed):
			conflicts++
		default:
			t.Fatal(err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatal("overlapping owners were not excluded", successes, conflicts)
	}
}
