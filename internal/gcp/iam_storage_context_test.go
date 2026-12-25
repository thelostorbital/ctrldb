// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

func TestObjectIAMPolicyLookupRejectsForeignOrBroadenedContext(t *testing.T) {
	baseline := bootstrap.PermissionRequirement{Permission: "storage.objects.get", FullResourceName: "//storage.googleapis.com/projects/_/buckets/example-bucket", ResourceName: "projects/_/buckets/example-bucket/objects/locks/example.json", ResourceType: "storage.googleapis.com/Object", ResourceService: "storage.googleapis.com"}
	if !bootstrap.PermissionResourceContextMatches(baseline) {
		t.Fatal("exact object context rejected")
	}
	for _, fault := range []string{"foreign bucket", "project parent", "wrong type", "wrong service", "bucket permission", "empty object", "traversal"} {
		t.Run(fault, func(t *testing.T) {
			r := baseline
			switch fault {
			case "foreign bucket":
				r.FullResourceName = "//storage.googleapis.com/projects/_/buckets/other-bucket"
			case "project parent":
				r.FullResourceName = "//cloudresourcemanager.googleapis.com/projects/example-project"
			case "wrong type":
				r.ResourceType = "storage.googleapis.com/Bucket"
			case "wrong service":
				r.ResourceService = "compute.googleapis.com"
			case "bucket permission":
				r.Permission = "storage.buckets.update"
			case "empty object":
				r.ResourceName = "projects/_/buckets/example-bucket/objects/"
			case "traversal":
				r.ResourceName = "projects/_/buckets/example-bucket/objects/../record"
			}
			if bootstrap.PermissionResourceContextMatches(r) {
				t.Fatal("foreign or expanded context accepted")
			}
		})
	}
}

func TestStagedObjectPermissionProofUsesExactObjectContext(t *testing.T) {
	plan := storagePermissionFixturePlan(t, true)
	configuration := validHarnessConfiguration(t)
	expected, err := bootstrapStepPermissionGrants(storageTestAccount, configuration, plan, "k2l-bootstrap-lock")
	if err != nil {
		t.Fatal(err)
	}
	simulator := newIAMSimulator(t)
	var probes []IAMProbe
	for _, r := range expected {
		probes = append(probes, IAMProbe{StepID: r.StepID, Principal: r.Principal, Permission: r.Permission, FullResourceName: r.FullResourceName, ResourceName: r.ResourceName, ResourceType: r.ResourceType, ResourceService: r.ResourceService, Expected: IAMDecisionGranted})
	}
	seedOracle(simulator, probes)
	client := testIAMClient(t, simulator)
	request := BootstrapPermissionProofRequest{Account: storageTestAccount, Configuration: configuration, Preflight: verifiedClaimPreflight(t, fixedClock())}
	proof, err := client.ProveBootstrapStepPermissions(context.Background(), request, plan, "k2l-bootstrap-lock")
	if err != nil || len(proof.Grants) != len(expected) || len(simulator.calls) != len(expected) {
		t.Fatal("exact object proof failed", err)
	}
	for i, r := range expected {
		if proof.Grants[i] != r {
			t.Fatal("object proof changed approved scope")
		}
	}
}
