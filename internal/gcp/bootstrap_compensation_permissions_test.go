// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"testing"
	"time"
)

func TestBootstrapCompensationPermissionPortUsesDeleteCatalogue(t *testing.T) {
	read, sdk := testReadClient(t, "valid", 5*time.Second)
	permissionAPIResponse(t, sdk, `[{"config":{"name":"policytroubleshooter.googleapis.com"},"state":"ENABLED"}]`, 0)
	simulator := newIAMSimulator(t)
	plan := storageFixturePlan(t)
	var probes []IAMProbe
	for _, intent := range plan.Intents() {
		if intent.StepID == "t1-network" {
			for _, p := range intent.CompensationPermissions {
				probes = append(probes, IAMProbe{StepID: p.StepID, Principal: p.Principal, Permission: p.Permission, FullResourceName: p.FullResourceName, ResourceName: p.ResourceName, ResourceType: p.ResourceType, ResourceService: p.ResourceService, Expected: IAMDecisionGranted})
			}
		}
	}
	seedOracle(simulator, probes)
	now := plan.Plan().CreatedAt.Add(time.Minute)
	read.clock = func() time.Time { return now }
	iam := testIAMClient(t, simulator)
	iam.clock = read.clock
	port, err := NewBootstrapPermissionPort(read, iam, validHarnessConfiguration(t), plan)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := port.ProveCompensationPermissions(context.Background(), plan, "t1-network")
	if err != nil || simulator.mutations != 0 {
		t.Fatal("compensation proof", err)
	}
	if err := bootstrap.ValidateCompensationPermissionEvidence(plan, "t1-network", proof, now); err != nil {
		t.Fatal(err)
	}
	if err := bootstrap.ValidateStepPermissionEvidence(plan, "t1-network", proof, now); err == nil {
		t.Fatal("delete proof authorized creation")
	}
	hasDelete := false
	for _, p := range proof.Grants {
		if p.Permission == "compute.networks.delete" {
			hasDelete = true
		}
	}
	if !hasDelete {
		t.Fatal("missing delete permission")
	}
}

func TestBootstrapCompensationPermissionPortRejectsBeforeDiscovery(t *testing.T) {
	plan := storageFixturePlan(t)
	port, err := NewBootstrapPermissionPort(&ReadClient{}, &IAMClient{}, validHarnessConfiguration(t), plan)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []string{"", "foreign-step", "k1b-audit-retention-lock"} {
		if _, err := port.ProveCompensationPermissions(context.Background(), plan, step); err == nil {
			t.Fatal("unbound compensation accepted")
		}
	}
	if _, err := port.ProveCompensationPermissions(context.Background(), bootstrap.CompiledPlan{}, "t1-network"); err == nil {
		t.Fatal("foreign plan accepted")
	}
}
