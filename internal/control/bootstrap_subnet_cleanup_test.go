// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"testing"
)

func TestSubnetCleanupRequiresOriginalClaimAndSingleDispatch(t *testing.T) {
	store, audit, _, auth, clock := cleanupResourceStoreFixture(t, "t2-subnet")
	ctx := context.Background()
	permissions := cleanupPermissionFixture(t, store, auth)
	before := len(audit.Names())
	if _, err := store.ClaimNetworkCleanup(ctx, auth, permissions); err == nil {
		t.Fatal("subnet admitted as global network")
	}
	missing := permissions
	missing.Grants = nil
	if _, err := store.ClaimSubnetCleanup(ctx, auth, missing); err == nil {
		t.Fatal("missing compensation permission admitted")
	}
	if len(audit.Names()) != before {
		t.Fatal("rejected admission wrote intent")
	}
	claim, err := store.ClaimSubnetCleanup(ctx, auth, permissions)
	if err != nil {
		t.Fatal(err)
	}
	record, err := claim.Record()
	if err != nil || record.Resource.ProviderID != auth.Resources[0].ProviderID || len(record.Resource.NetworkCreation.Routes) != 1 || !cleanupRequestIDPattern.MatchString(record.RequestID) {
		t.Fatalf("lost original subnet custody: %#v %v", record, err)
	}
	if _, err := store.ClaimSubnetCleanup(ctx, auth, permissions); err == nil {
		t.Fatal("duplicate cleanup intent")
	}
	if err := claim.BeginDispatch(ctx, clock()); err != nil {
		t.Fatal(err)
	}
	if _, err := claim.RecordOutcome(ctx, NetworkCleanupOutcome{}, clock()); err == nil {
		t.Fatal("subnet outcome without durable direct submission")
	}
	recordCleanupSubmissionFixture(t, claim, clock(), false)
	if err := claim.BeginDispatch(ctx, clock()); err == nil {
		t.Fatal("duplicate dispatch")
	}
	if _, err := claim.RecordOutcome(ctx, NetworkCleanupOutcome{}, clock()); err != nil {
		t.Fatal(err)
	}
}

// A delete grant alone must never admit cleanup when the caller cannot inspect
// dependencies or establish the asynchronous provider outcome.
func TestSubnetCleanupRejectsEachDeniedReadPrerequisite(t *testing.T) {
	store, audit, _, auth, _ := cleanupResourceStoreFixture(t, "t2-subnet")
	original := cleanupPermissionFixture(t, store, auth)
	for index, grant := range original.Grants {
		if grant.Permission == "compute.subnetworks.delete" {
			continue
		}
		t.Run(grant.Permission, func(t *testing.T) {
			proof := cleanupPermissionFixture(t, store, auth)
			proof.Grants[index].Granted = false
			proof.Revision = ""
			var err error
			proof.Revision, err = hashCanonicalJSON(proof)
			if err != nil {
				t.Fatal(err)
			}
			before := len(audit.Names())
			if _, err := store.ClaimSubnetCleanup(context.Background(), auth, proof); err == nil {
				t.Fatal("denied dependency read admitted")
			}
			if len(audit.Names()) != before {
				t.Fatal("denied dependency read wrote cleanup intent")
			}
		})
	}
}
