// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"strings"
	"testing"
)

func TestDeploymentPlanIncludesIndependentTransferIdentity(t *testing.T) {
	request, _ := requestFixture(t)
	plan, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	var wire planWire
	if json.Unmarshal(plan.JSON(), &wire) != nil {
		t.Fatal("plan")
	}
	found := false
	for _, r := range wire.Resources {
		if r.ID == "transfer-identity" {
			found = true
			if r.Kind != observation.ResourceServiceAccount || r.Project != request.Configuration.Project() || r.Location != "global" || r.Name != "ctrldb-transfer@example-project.iam.gserviceaccount.com" || r.Name == request.Configuration.HostServiceAccount() {
				t.Fatal("incorrect transfer target")
			}
		}
	}
	if !found {
		t.Fatal("DR writer omitted")
	}
	for _, id := range []string{"host-identity", "backup-storage", "backup-and-pitr"} {
		seen := false
		for _, step := range wire.Steps {
			if step.ID == id {
				for _, target := range step.Targets {
					seen = seen || target == "transfer-identity"
				}
			}
		}
		if !seen {
			t.Fatal("step omitted DR identity", id)
		}
	}
	if strings.Contains(strings.Join(wire.Blockers, "\n"), "DR transfer identity must use") {
		t.Fatal("valid production namespace rejected")
	}
	if _, err := Parse(plan.JSON()); err != nil {
		t.Fatal(err)
	}
}
func TestDeploymentPlanRefusesExistingTransferIdentity(t *testing.T) {
	request, seed := requestFixture(t)
	seed.Resources = append(seed.Resources, observation.Resource{Kind: observation.ResourceServiceAccount, Name: "ctrldb-transfer@example-project.iam.gserviceaccount.com", Project: request.Configuration.Project(), Location: "global", ProviderID: "projects/example-project/serviceAccounts/ctrldb-transfer@example-project.iam.gserviceaccount.com", ImmutableID: "123456789012345678901"})
	var err error
	request.Inventory, err = observation.NewProvisioningInventory(seed, request.Configuration.Revision())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Compile(request); err == nil {
		t.Fatal("existing DR identity silently adopted")
	}
}
func TestDeploymentPlanAcceptsScopedTransferReview(t *testing.T) {
	request, seed := requestFixture(t)
	raw := strings.ReplaceAll(string(request.Configuration.Manifest().JSON()), "ctrldb-transfer@", "ctrldb-staging-transfer@")
	doc, err := config.DecodeManifest([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	request.Configuration, err = config.ProvisioningConfigurationFromManifest(doc)
	if err != nil {
		t.Fatal(err)
	}
	request.Inventory, err = observation.NewProvisioningInventory(seed, request.Configuration.Revision())
	if err != nil {
		t.Fatal(err)
	}
	plan, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	review, err := plan.Review(request.Now)
	if err != nil {
		t.Fatal(err)
	}
	if review.ApprovalReady || strings.Contains(strings.Join(review.Blockers, "\n"), "DR transfer identity must use") {
		t.Fatal("incorrect readiness or namespace result")
	}
}

func TestDeploymentPlanBlocksForeignTransferNamespace(t *testing.T) {
	request, seed := requestFixture(t)
	raw := strings.ReplaceAll(string(request.Configuration.Manifest().JSON()), "ctrldb-transfer@", "foreign-transfer@")
	doc, err := config.DecodeManifest([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	request.Configuration, err = config.ProvisioningConfigurationFromManifest(doc)
	if err != nil {
		t.Fatal(err)
	}
	request.Inventory, err = observation.NewProvisioningInventory(seed, request.Configuration.Revision())
	if err != nil {
		t.Fatal(err)
	}
	plan, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	review, err := plan.Review(request.Now)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(review.Blockers, "\n"), "DR transfer identity must use") {
		t.Fatal("foreign generated namespace not blocked")
	}
}
