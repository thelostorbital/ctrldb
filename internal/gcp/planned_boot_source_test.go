// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"fmt"
	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"os"
	"strings"
	"testing"
	"time"
)

func plannedSourceFixture(t *testing.T, source PublicBootSource, metadata ...BootMetadataEvidence) provision.Plan {
	t.Helper()
	content, err := os.ReadFile("../config/testdata/manifest-v1alpha1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(content), "    target: three-member", "    target: single-member", 1)
	text = strings.Replace(text, "    subnet: ctrldb-staging\n", "    subnet: ctrldb-staging\n    networkProvisioning: {cidr: 10.20.0.0/24, router: ctrldb-staging-router, nat: ctrldb-staging-nat}\n", 1)
	text = strings.ReplaceAll(text, "ubuntu-2404-lts-amd64", "ubuntu-2204-lts")
	doc, err := config.DecodeManifest([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	target, err := config.ProvisioningConfigurationFromManifest(doc)
	if err != nil {
		t.Fatal(err)
	}
	now := fixedClock()
	provider := func(path string) string { return "projects/" + target.Project() + "/" + path }
	seed := observation.Seed{Account: "operator@example.invalid", Project: target.Project(), Region: target.Region(), Zone: target.Zone(), GcloudVersion: observation.SupportedGcloudVersion, CompletenessPolicy: observation.GcloudCompletenessPolicy, ObservedAt: now, ValidUntil: now.Add(5 * time.Minute), Schemas: observation.ProvisioningSchemas(), Exhaustive: true,
		Regions:      []observation.Region{{Name: target.Region(), Availability: observation.AvailabilityUp, ProviderID: provider("regions/" + target.Region())}},
		Zones:        []observation.Zone{{Name: target.Zone(), Region: target.Region(), Availability: observation.AvailabilityUp, ProviderID: provider("zones/" + target.Zone())}},
		MachineTypes: []observation.MachineType{{Name: target.MachineType(), Zone: target.Zone(), GuestCPUs: 2, MemoryMiB: 4096, ProviderID: provider("zones/" + target.Zone() + "/machineTypes/" + target.MachineType())}},
	}
	for _, name := range observation.ProvisioningInventoryAPIs() {
		seed.APIs = append(seed.APIs, observation.APIService{Name: name, State: observation.APIEnabled})
	}
	accounts, _ := provision.PrerequisiteServiceAccounts(target)
	for i, account := range accounts {
		seed.Resources = append(seed.Resources, observation.Resource{Kind: observation.ResourceServiceAccount, Name: account, Project: target.Project(), Location: "global", ProviderID: "projects/" + target.Project() + "/serviceAccounts/" + account, ImmutableID: fmt.Sprintf("1%020d", i)})
	}
	inventory, err := observation.NewProvisioningInventory(seed, target.Revision())
	if err != nil {
		t.Fatal(err)
	}
	request := provision.Request{Configuration: target, Inventory: inventory, Account: seed.Account, Now: now, BootImage: source.Pin().JSON(), PublicBootSource: source.JSON()}
	if len(metadata) > 0 {
		request.BootMetadata = metadata[0].JSON()
	}
	plan, err := provision.Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func TestPlannedBootSourceRevalidation(t *testing.T) {
	for _, fault := range []string{"none", "aged review", "replacement", "policy drift", "expired", "future", "canceled", "zero plan", "expires during reads"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, r, fixture := publicBootSourceClient(t)
			c.evidenceTTL = 30 * time.Second
			source, err := c.ObservePublicBootSource(context.Background(), r)
			if err != nil {
				t.Fatal(err)
			}
			plan := plannedSourceFixture(t, source)
			calls := len(commandLog(t, sdk))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "replacement":
				changed := strings.ReplaceAll(fixture, "12345", "12346")
				scriptResponse(t, sdk, "compute_images_describe-from-family_ubuntu-2204-lts", changed, 0)
				scriptResponse(t, sdk, "compute_images_describe_12346", changed, 0)
			case "policy drift":
				scriptResponse(t, sdk, trustedImagesCommand, `{"constraint":"constraints/compute.trustedImageProjects","listPolicy":{"allowedValues":["projects/ubuntu-os-cloud"]}}`, 0)
			case "expired":
				c.clock = func() time.Time { return fixedClock().Add(time.Hour) }
			case "future":
				c.clock = func() time.Time { return fixedClock().Add(-time.Second) }
			case "canceled":
				cancel()
			case "zero plan":
				plan = provision.Plan{}
			case "expires during reads":
				count := 0
				c.clock = func() time.Time {
					count++
					if count > 1 {
						return fixedClock().Add(time.Hour)
					}
					return fixedClock()
				}
			case "aged review":
				c.clock = func() time.Time { return fixedClock().Add(31 * time.Second) }
			case "none":
				c.clock = func() time.Time { return fixedClock().Add(time.Second) }
			}
			got, err := c.RevalidatePlannedBootSource(ctx, plan)
			if fault == "aged review" {
				if err != nil || !got.FreshFor(plan, fixedClock().Add(31*time.Second)) {
					t.Fatal("fresh revalidation of aged review refused", err)
				}
				return
			}
			if fault == "none" {
				if err != nil || !got.FreshFor(plan, fixedClock().Add(time.Second)) {
					t.Fatal("fresh plan revalidation failed", err)
				}
				if got.FreshFor(plan, got.validUntil) || got.FreshFor(plan, fixedClock()) || got.FreshFor(provision.Plan{}, fixedClock().Add(time.Second)) {
					t.Fatal("evidence escaped original plan or time window")
				}
			} else if err == nil || got.FreshFor(plan, fixedClock()) {
				t.Fatal("unsafe revalidation accepted")
			}
			if fault == "expired" || fault == "future" || fault == "canceled" || fault == "zero plan" {
				if len(commandLog(t, sdk)) != calls {
					t.Fatal("invalid plan initiated provider reads")
				}
			}
			for _, line := range commandLog(t, sdk) {
				if strings.Contains(line, " create ") || strings.Contains(line, " delete ") {
					t.Fatal("read-only revalidation mutated provider")
				}
			}
		})
	}
}
