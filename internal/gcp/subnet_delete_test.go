// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

// A test runner cannot stand in for the pinned numeric SDK boundary. The
// durable claim must stay unconsumed and must not fall back to the older CLI
// deletion path when that boundary is unavailable.
func TestSubnetCleanupRequiresPinnedNumericBoundary(t *testing.T) {
	claim, target, _, _ := durableCleanupKindFixture(t, bootstrap.IntentSubnet)
	client, fake := testNetworkClient(t)
	result, err := client.CompensateNetworkClaim(context.Background(), claim, target)
	if err == nil || result.VerifiedAbsent || result.ResultRef.Descriptor.Generation != 0 ||
		result.SubmissionRef.Descriptor.Generation != 0 {
		t.Fatalf("unpinned subnet cleanup accepted: %#v %v", result, err)
	}
	for _, call := range fake.calls {
		if strings.Contains(strings.Join(call, " "), " delete ") {
			t.Fatal("legacy subnet delete dispatched")
		}
	}
}

func TestSubnetCleanupDependencyInventoryRejectsUncertainState(t *testing.T) {
	expected := expectedNetworkResource{
		command:  commandContext{account: networkTestAccount, project: "example-project", region: "us-central1"},
		resource: bootstrap.DesiredResource{ProviderID: "projects/example-project/regions/us-central1/subnetworks/ctrldb-test-subnet"},
		vpc:      "ctrldb-test-vpc",
	}
	subnet := computeBase + "regions/us-central1/subnetworks/ctrldb-test-subnet"
	for name, change := range map[string]func([]networkFakeStep){
		"empty": func([]networkFakeStep) {},
		"workload": func(s []networkFakeStep) {
			s[0] = ok(`[{"id":"9001","networkInterfaces":[{"subnetwork":"` + subnet + `"}]}]`)
		},
		"partial workload": func(s []networkFakeStep) { s[0] = ok(`[{"id":"9001"}]`) },
		"address": func(s []networkFakeStep) {
			s[1] = ok(`[{"id":"9001","subnetwork":"` + subnet + `"}]`)
		},
		"forwarding rule": func(s []networkFakeStep) {
			s[2] = ok(`[{"id":"9001","subnetwork":"` + subnet + `"}]`)
		},
		"router": func(s []networkFakeStep) {
			s[3] = ok(`[{"id":"9001","network":"` + computeBase + `global/networks/ctrldb-test-vpc"}]`)
		},
		"null inventory":      func(s []networkFakeStep) { s[1] = ok("null") },
		"duplicate inventory": func(s []networkFakeStep) { s[1] = ok(`[{"id":"9001"},{"id":"9001"}]`) },
	} {
		t.Run(name, func(t *testing.T) {
			script := []networkFakeStep{ok("[]"), ok("[]"), ok("[]"), ok("[]")}
			change(script)
			client, fake := testNetworkClient(t, script...)
			err := client.requireNoSubnetDependents(context.Background(), expected)
			if (err == nil) != (name == "empty") {
				t.Fatalf("incorrect dependency decision: %v", err)
			}
			for _, call := range fake.calls {
				if strings.Contains(strings.Join(call, " "), " delete ") {
					t.Fatal("dependency check mutated provider")
				}
			}
		})
	}
}
