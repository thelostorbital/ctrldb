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
	if err != nil || record.Resource.ProviderID != auth.Resources[0].ProviderID || len(record.Resource.NetworkCreation.Routes) != 1 {
		t.Fatalf("lost original subnet custody: %#v %v", record, err)
	}
	if _, err := store.ClaimSubnetCleanup(ctx, auth, permissions); err == nil {
		t.Fatal("duplicate cleanup intent")
	}
	if err := claim.BeginDispatch(ctx, clock()); err != nil {
		t.Fatal(err)
	}
	if err := claim.BeginDispatch(ctx, clock()); err == nil {
		t.Fatal("duplicate dispatch")
	}
	if _, err := claim.RecordOutcome(ctx, NetworkCleanupOutcome{}, clock()); err != nil {
		t.Fatal(err)
	}
}
