// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"testing"
)

func TestFirewallCleanupClaimsAreOriginalPerResourceAndSingleUse(t *testing.T) {
	store, audit, _, auth, clock := cleanupResourceStoreFixture(t, "t4-firewall")
	ctx := context.Background()
	compensation := cleanupPermissionFixture(t, store, auth)
	before := len(audit.Names())
	if _, err := store.ClaimNetworkCleanup(ctx, auth, compensation); err == nil {
		t.Fatal("firewall admitted as network")
	}
	if _, err := store.ClaimFirewallCleanup(ctx, auth, compensation, "foreign-resource"); err == nil {
		t.Fatal("foreign resource admitted")
	}
	if len(audit.Names()) != before {
		t.Fatal("invalid selection wrote intent")
	}
	for _, resource := range auth.Resources {
		claim, err := store.ClaimFirewallCleanup(ctx, auth, compensation, resource.ResourceID)
		if err != nil {
			t.Fatal(err)
		}
		record, err := claim.Record()
		if err != nil || record.Resource.ResourceID != resource.ResourceID || len(record.Authorization.Resources) != 2 || len(record.Resource.NetworkCreation.Routes) != 0 {
			t.Fatalf("selection lost original authorization: %#v %v", record, err)
		}
		if _, err := store.ClaimFirewallCleanup(ctx, auth, compensation, resource.ResourceID); err == nil {
			t.Fatal("duplicate cleanup intent admitted")
		}
		if err := claim.BeginDispatch(ctx, clock()); err != nil {
			t.Fatal(err)
		}
		if err := claim.BeginDispatch(ctx, clock()); err == nil {
			t.Fatal("duplicate dispatch admitted")
		}
		if _, err := claim.RecordOutcome(ctx, NetworkCleanupOutcome{}, clock()); err != nil {
			t.Fatal(err)
		}
	}
}

func TestFirewallCleanupRejectsMissingCompensationPermissions(t *testing.T) {
	store, audit, _, auth, _ := cleanupResourceStoreFixture(t, "t4-firewall")
	permissions := cleanupPermissionFixture(t, store, auth)
	permissions.Grants = nil
	before := len(audit.Names())
	if _, err := store.ClaimFirewallCleanup(context.Background(), auth, permissions, auth.Resources[0].ResourceID); err == nil {
		t.Fatal("missing permission admitted")
	}
	if len(audit.Names()) != before {
		t.Fatal("missing permission wrote intent")
	}
}
