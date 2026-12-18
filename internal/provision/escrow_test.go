// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

func escrowPlanFixture(t *testing.T) (Request, observation.Seed) {
	t.Helper()
	request, seed := requestFixture(t)
	doc, err := config.DecodeManifest(bytes.Replace(request.Configuration.Manifest().JSON(), []byte(`"secretPrefix":"ctrldb-staging"`), []byte(`"secretPrefix":"ctrldb-staging-escrow-"`), 1))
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
	return request, seed
}

func TestEscrowPlanIncludesEverySecretAndRoleAndRejectsExistingTargets(t *testing.T) {
	request, seed := escrowPlanFixture(t)
	plan, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	var wire planWire
	if json.Unmarshal(plan.JSON(), &wire) != nil || len(wire.Escrow) == 0 || len(wire.EscrowSHA256) != 64 {
		t.Fatal("escrow omitted from review")
	}
	if _, err := Parse(plan.JSON()); err != nil {
		t.Fatal("canonical escrow review rejected", err)
	}
	targets := map[string]bool{}
	for _, step := range wire.Steps {
		if step.ID == "secure-host-stack" {
			for _, id := range step.Targets {
				targets[id] = true
			}
		}
	}
	count := 0
	for _, resource := range wire.Resources {
		if !strings.HasPrefix(resource.ID, "escrow-") {
			continue
		}
		count++
		if !targets[resource.ID] {
			t.Fatal("escrow resource missing from deployment step")
		}
		prefix := "secrets/"
		if resource.Kind == observation.ResourceCustomRole {
			prefix = "roles/"
		}
		candidate := seed
		candidate.Resources = append([]observation.Resource(nil), seed.Resources...)
		candidate.Resources = append(candidate.Resources, observation.Resource{Kind: resource.Kind, Name: resource.Name, Project: resource.Project, Location: resource.Location, ProviderID: "projects/" + resource.Project + "/" + prefix + resource.Name})
		inventory, err := observation.NewProvisioningInventory(candidate, request.Configuration.Revision())
		if err != nil {
			t.Fatal(err)
		}
		attempt := request
		attempt.Inventory = inventory
		if _, err := Compile(attempt); err == nil {
			t.Fatal("existing escrow target was adopted", resource.ID)
		}
	}
	if count != 5 {
		t.Fatal("missing escrow resources")
	}
}

func TestEscrowReviewRejectsRehashedPermissionAndDestinationChanges(t *testing.T) {
	request, _ := escrowPlanFixture(t)
	original, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"permission", "destination", "role", "hash", "omitted"} {
		t.Run(fault, func(t *testing.T) {
			var wire planWire
			if json.Unmarshal(original.JSON(), &wire) != nil {
				t.Fatal("fixture")
			}
			switch fault {
			case "permission":
				wire.Escrow = bytes.Replace(wire.Escrow, []byte("secretmanager.versions.add"), []byte("secretmanager.versions.access"), 1)
			case "destination":
				wire.Escrow = bytes.Replace(wire.Escrow, []byte("ctrldb-staging-escrow-root"), []byte("foreign-secret"), 1)
			case "role":
				wire.Escrow = bytes.Replace(wire.Escrow, []byte("each-secret"), []byte("project"), 1)
			case "hash":
				wire.EscrowSHA256 = strings.Repeat("f", 64)
			case "omitted":
				wire.Escrow = nil
				wire.EscrowSHA256 = ""
			}
			if _, err := Parse(rehashReview(t, wire)); err == nil {
				t.Fatal("tampered escrow review accepted")
			}
		})
	}
}

func TestUnsupportedEscrowRemainsVisibleAndNonExecutable(t *testing.T) {
	request, _ := requestFixture(t)
	plan, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	var wire planWire
	if json.Unmarshal(plan.JSON(), &wire) != nil {
		t.Fatal("fixture")
	}
	found := false
	for _, blocker := range wire.Blockers {
		if strings.Contains(blocker, "host escrow requires") {
			found = true
		}
	}
	if !found || wire.MutationReady || len(wire.Escrow) != 0 {
		t.Fatal("unsupported escrow silently rewritten or enabled")
	}
}
