// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
)

func TestNamespacedNetworkAndIAMMatchTheCompiledPlan(t *testing.T) {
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
	desired, err := IAMDesiredIdentities(configuration, storageTestAccount)
	if err != nil {
		t.Fatal(err)
	}
	if err := desired.validate(); err != nil {
		t.Fatal(err)
	}
	for _, role := range desired.Roles {
		if !strings.HasSuffix(role.ID, "_abcdef12") || ValidateIAMRoleDefinition(role) != nil {
			t.Fatalf("unscoped role: %#v", role)
		}
	}
	for _, binding := range desired.ProjectBindings {
		if binding.Condition != nil && !strings.Contains(binding.Condition.Expression, prefix) {
			t.Fatal("unscoped provider condition")
		}
	}
	converted, err := iamDesiredIdentitiesFromPlan(configuration, storageTestAccount, plan.DesiredState().IAMIdentities)
	if err != nil || !iamEqualDesiredIdentities(desired, converted) {
		t.Fatal("provider IAM disagrees with compiler")
	}
}

func TestNamespacedPermissionProofDeniesOtherSessionResources(t *testing.T) {
	configuration := validHarnessConfiguration(t, "ctrldb-test-abcdef12-")
	principals, err := IAMHarnessPrincipals(configuration, storageTestAccount)
	if err != nil {
		t.Fatal(err)
	}
	other := "ctrldb-test-ffffffff-node"
	preflight := verifiedClaimPreflight(t, fixedClock(), observation.Resource{Kind: observation.ResourceInstance, Name: other,
		Project: storageTestProject, Location: networkTestZone, ProviderID: "projects/example-project/zones/us-central1-a/instances/" + other})
	probes, err := IAMExpectedProbes(principals, configuration, preflight, "t8-isolation-gate")
	if err != nil {
		t.Fatal(err)
	}
	for _, check := range []struct {
		principal, permission, suffix string
		decision                      IAMDecision
	}{
		{principals.TestOperator.Email, "compute.instances.create", configuration.NamePrefix() + "probe", IAMDecisionGranted},
		{principals.TestOperator.Email, "compute.instances.create", other, IAMDecisionNotGranted},
		{principals.TestDestructive.Email, "compute.instances.delete", other, IAMDecisionNotGranted},
		{principals.TestDestructive.Email, "compute.firewalls.delete", configuration.Names().IAPFirewall, IAMDecisionNotGranted},
	} {
		probe, ok := findProbe(probes, check.principal, check.permission, check.suffix)
		if !ok || probe.Expected != check.decision {
			t.Fatalf("missing namespace permission boundary: %#v", check)
		}
	}
}

func TestNamespacedSavedClaimCannotRetargetAnotherNamespace(t *testing.T) {
	plan := storageFixturePlan(t, "ctrldb-test-abcdef12-")
	envelope := verifiedClaimEnvelope(t, plan)
	now := plan.Plan().CreatedAt.Add(2 * time.Minute)
	preflight := verifiedClaimPreflight(t, now)
	claim := verifiedClaimForStep(t, plan, envelope, "t1-network", preflight)
	client, fake := testNetworkClient(t)
	client.clock = func() time.Time { return now }
	target := NetworkTarget{Account: storageTestAccount, Configuration: validHarnessConfiguration(t, "ctrldb-test-ffffffff-"), Preflight: preflight}
	if _, err := client.ApplyVerifiedClaim(context.Background(), claim, envelope, target); err == nil || len(fake.calls) != 0 {
		t.Fatal("saved claim retargeted another namespace")
	}
	if _, err := iamDesiredIdentitiesFromPlan(target.Configuration, storageTestAccount, plan.DesiredState().IAMIdentities); err == nil {
		t.Fatal("saved IAM roles retargeted another namespace")
	}
}
