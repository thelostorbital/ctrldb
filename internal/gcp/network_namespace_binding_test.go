// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestNetworkNamespaceBindsCompilerResources(t *testing.T) {
	prefix := "ctrldb-test-abcdef12-"
	configuration := validHarnessConfiguration(t, prefix)
	plan := storageFixturePlan(t, prefix)
	envelope := verifiedClaimEnvelope(t, plan)
	now := plan.Plan().CreatedAt.Add(2 * time.Minute)
	preflight := verifiedClaimPreflight(t, now)
	target := NetworkTarget{Account: storageTestAccount, Configuration: configuration, Preflight: preflight}
	for _, kind := range networkKinds {
		intent := networkIntent(kind)
		claim := verifiedClaimForStep(t, plan, envelope, intent.StepID, preflight)
		script := presentScript(kind)
		for i := range script {
			script[i].stdout = strings.ReplaceAll(script[i].stdout, "ctrldb-test-", prefix)
		}
		// Ownership descriptions bind to the namespaced compiler fingerprint.
		for _, resource := range plan.DesiredResources() {
			original, ok := goldenNetworkResources()[resource.ID]
			if !ok {
				continue
			}
			for i := range script {
				script[i].stdout = strings.ReplaceAll(script[i].stdout, original.DesiredStateFingerprint, resource.DesiredStateFingerprint)
			}
		}
		client, fake := testNetworkClient(t, script...)
		client.clock = func() time.Time { return now }
		if _, err := client.ApplyVerifiedClaim(context.Background(), claim, envelope, target); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		assertNoCreate(t, fake.calls)
	}
}

func TestNetworkNamespaceCannotRetargetVerifiedClaim(t *testing.T) {
	plan := storageFixturePlan(t, "ctrldb-test-abcdef12-")
	envelope := verifiedClaimEnvelope(t, plan)
	now := plan.Plan().CreatedAt.Add(2 * time.Minute)
	preflight := verifiedClaimPreflight(t, now)
	claim := verifiedClaimForStep(t, plan, envelope, "t1-network", preflight)
	client, fake := testNetworkClient(t)
	client.clock = func() time.Time { return now }
	target := NetworkTarget{Account: storageTestAccount, Configuration: validHarnessConfiguration(t, "ctrldb-test-ffffffff-"), Preflight: preflight}
	if _, err := client.ApplyVerifiedClaim(context.Background(), claim, envelope, target); err == nil || len(fake.calls) != 0 {
		t.Fatal("claim retargeted another namespace")
	}
}
