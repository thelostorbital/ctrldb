// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/gcp"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

func inventoryCLISeed(request gcp.ProvisioningReadRequest) observation.Seed {
	c := request.Configuration
	s := observation.Seed{
		Account: request.Account, Project: c.Project(), Region: c.Region(), Zone: c.Zone(),
		GcloudVersion: "586.0.0", CompletenessPolicy: observation.GcloudCompletenessPolicy,
		ObservedAt: fixedNow.Add(-time.Minute), ValidUntil: fixedNow.Add(time.Minute),
		Schemas: observation.ProvisioningSchemas(), Exhaustive: true,
		Regions: []observation.Region{{Name: c.Region(), Availability: observation.AvailabilityUp, ProviderID: "projects/" + c.Project() + "/regions/" + c.Region()}},
		Zones:   []observation.Zone{{Name: c.Zone(), Region: c.Region(), Availability: observation.AvailabilityUp, ProviderID: "projects/" + c.Project() + "/zones/" + c.Zone()}},
	}
	for _, name := range observation.ProvisioningInventoryAPIs() {
		s.APIs = append(s.APIs, observation.APIService{Name: name, State: observation.APIEnabled})
	}
	return s
}

func TestInventoryShowsProjectScopeAndResourceIdentities(t *testing.T) {
	path := provisioningCLIManifest(t)
	observer := provisioningObserverFunc(func(_ context.Context, request gcp.ProvisioningReadRequest) (observation.ProvisioningInventory, error) {
		s := inventoryCLISeed(request)
		s.Resources = []observation.Resource{
			{Kind: observation.ResourceBucket, Name: "example-inventory-backup", Project: s.Project, Location: s.Region, ProviderID: "projects/" + s.Project + "/global/storage.bucket/example-inventory-backup", ImmutableID: "12345"},
			{Kind: observation.ResourceNetwork, Name: "foreign-network", Project: s.Project, Location: "global", ProviderID: "projects/" + s.Project + "/global/networks/foreign-network"},
		}
		s.APIs[0].State = observation.APIDisabled
		return observation.NewProvisioningInventory(s, request.Configuration.Revision())
	})
	for _, command := range [][]string{{"inventory"}, {"provision", "inventory"}} {
		args := append(append([]string(nil), command...), "--manifest", path, "--account", fixtureAccount)
		text := runCLI(t, Providers{Provisioning: observer}, fixedNow, args...)
		if text.code != ExitOK {
			t.Fatal(text)
		}
		for _, want := range []string{"across the project", "outside this environment", "Ownership, deletion authority and database health are unverified", "foreign-network", "immutable ID: not observed", "immutable ID: 12345", "secretmanager.secret (none observed)", "compute.googleapis.com (disabled)", "secretmanager.googleapis.com (enabled)"} {
			if !strings.Contains(text.stdout, want) {
				t.Fatalf("missing %q: %s", want, text.stdout)
			}
		}
		result := runCLI(t, Providers{Provisioning: observer}, fixedNow, append(args, "--json")...)
		var output struct {
			Schema    string                     `json:"schema"`
			Scope     []observation.ResourceKind `json:"scope"`
			Resources []observation.Resource     `json:"resources"`
		}
		if result.code != ExitOK || json.Unmarshal([]byte(result.stdout), &output) != nil || output.Schema != observation.ProvisioningInventorySchema || len(output.Scope) != 12 || len(output.Resources) != 2 {
			t.Fatal("JSON inventory missing resources or scope", result)
		}
	}
}

func TestInventoryRejectsUnusableEvidenceWithoutOutput(t *testing.T) {
	for _, fault := range []string{"expired", "future", "account", "manifest", "project", "region", "zone", "zero", "error", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			path := provisioningCLIManifest(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			observer := provisioningObserverFunc(func(_ context.Context, request gcp.ProvisioningReadRequest) (observation.ProvisioningInventory, error) {
				s := inventoryCLISeed(request)
				hash := request.Configuration.Revision()
				switch fault {
				case "expired":
					s.ValidUntil = fixedNow
				case "future":
					s.ObservedAt = fixedNow.Add(time.Second)
				case "account":
					s.Account = "other@example.invalid"
				case "manifest":
					hash = strings.Repeat("f", 64)
				case "project":
					s.Regions[0].ProviderID = strings.ReplaceAll(s.Regions[0].ProviderID, s.Project, "other-project")
					s.Zones[0].ProviderID = strings.ReplaceAll(s.Zones[0].ProviderID, s.Project, "other-project")
					s.Project = "other-project"
				case "region":
					s.Region = "europe-west1"
					s.Regions[0].Name = s.Region
					s.Regions[0].ProviderID = "projects/" + s.Project + "/regions/" + s.Region
					s.Zone = "europe-west1-b"
					s.Zones[0].Name, s.Zones[0].Region = s.Zone, s.Region
					s.Zones[0].ProviderID = "projects/" + s.Project + "/zones/" + s.Zone
				case "zone":
					s.Zone = s.Region + "-f"
					s.Zones[0].Name = s.Zone
					s.Zones[0].ProviderID = "projects/" + s.Project + "/zones/" + s.Zone
				case "zero":
					return observation.ProvisioningInventory{}, nil
				case "error":
					return observation.ProvisioningInventory{}, errors.New("inventory unavailable")
				case "canceled":
					cancel()
				}
				v, err := observation.NewProvisioningInventory(s, hash)
				if err != nil {
					t.Fatal(err)
				}
				return v, nil
			})
			var out, errOut strings.Builder
			code := Run([]string{"inventory", "--manifest", path, "--account", fixtureAccount, "--json"}, &out, &errOut, Environment{Context: ctx, Getenv: func(string) string { return "" }, HomeDir: func() (string, error) { return "", nil }, Now: func() time.Time { return fixedNow }}, Providers{Provisioning: observer})
			if code != ExitPreconditionFailed || out.Len() != 0 {
				t.Fatalf("unusable evidence emitted inventory: code=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
			}
		})
	}
}

func TestInventoryRejectsInvalidInputBeforeDiscovery(t *testing.T) {
	observer := provisioningObserverFunc(func(context.Context, gcp.ProvisioningReadRequest) (observation.ProvisioningInventory, error) {
		t.Fatal("invalid input reached provider")
		return observation.ProvisioningInventory{}, nil
	})
	for _, args := range [][]string{
		{"inventory"},
		{"inventory", "--manifest", provisioningCLIManifest(t)},
		{"inventory", "--manifest", "testdata/manifest-disposable.json", "--account", fixtureAccount},
	} {
		if result := runCLI(t, Providers{Provisioning: observer}, fixedNow, args...); result.code == ExitOK || result.stdout != "" {
			t.Fatal(result)
		}
	}
}
