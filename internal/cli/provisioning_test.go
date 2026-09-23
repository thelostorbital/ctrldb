// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/gcp"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

type provisioningObserverFunc func(context.Context, gcp.ProvisioningReadRequest) (observation.ProvisioningInventory, error)

func (fn provisioningObserverFunc) ObserveProvisioning(ctx context.Context, r gcp.ProvisioningReadRequest) (observation.ProvisioningInventory, error) {
	return fn(ctx, r)
}

func provisioningCLIManifest(t *testing.T) string {
	t.Helper()
	content, err := os.ReadFile("../config/testdata/manifest-v1alpha1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(strings.Replace(string(content), "ubuntu-2404-lts-amd64", "ubuntu-2204-lts", 1), "    target: three-member", "    target: single-member", 1)
	text = strings.Replace(text, "    subnet: ctrldb-staging\n", "    subnet: ctrldb-staging\n    networkProvisioning: {cidr: 10.20.0.0/24, router: ctrldb-staging-router, nat: ctrldb-staging-nat}\n", 1)
	path := filepath.Join(t.TempDir(), "manifest.yaml")
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestProvisioningPreflightRequiresFreshManifestBoundInventory(t *testing.T) {
	for _, fault := range []string{"valid", "expired", "foreign account", "foreign manifest", "provider error"} {
		t.Run(fault, func(t *testing.T) {
			path := provisioningCLIManifest(t)
			calls := 0
			observer := provisioningObserverFunc(func(_ context.Context, request gcp.ProvisioningReadRequest) (observation.ProvisioningInventory, error) {
				calls++
				if fault == "provider error" {
					return observation.ProvisioningInventory{}, errors.New("inventory unavailable")
				}
				c := request.Configuration
				provider := func(s string) string { return "projects/" + c.Project() + "/" + s }
				seed := observation.Seed{Account: request.Account, Project: c.Project(), Region: c.Region(), Zone: c.Zone(), GcloudVersion: "586.0.0", CompletenessPolicy: observation.GcloudCompletenessPolicy, ObservedAt: fixedNow.Add(-time.Minute), ValidUntil: fixedNow.Add(time.Minute), Schemas: observation.ProvisioningSchemas(), Exhaustive: true,
					Regions: []observation.Region{{Name: c.Region(), Availability: observation.AvailabilityUp, ProviderID: provider("regions/" + c.Region())}},
					Zones:   []observation.Zone{{Name: c.Zone(), Region: c.Region(), Availability: observation.AvailabilityUp, ProviderID: provider("zones/" + c.Zone())}},
				}
				for _, name := range observation.ProvisioningInventoryAPIs() {
					seed.APIs = append(seed.APIs, observation.APIService{Name: name, State: observation.APIEnabled})
				}
				hash := c.Revision()
				switch fault {
				case "expired":
					seed.ValidUntil = fixedNow
				case "foreign account":
					seed.Account = "foreign@example.invalid"
				case "foreign manifest":
					hash = strings.Repeat("a", 64)
				}
				inventory, err := observation.NewProvisioningInventory(seed, hash)
				if err != nil {
					t.Fatal(err)
				}
				return inventory, nil
			})
			result := runCLI(t, Providers{Provisioning: observer}, fixedNow, "provision", "preflight", "--manifest", path, "--account", fixtureAccount, "--json")
			if calls != 1 {
				t.Fatal("inventory not requested exactly once")
			}
			if fault != "valid" {
				if result.code != ExitPreconditionFailed || result.stdout != "" {
					t.Fatal("invalid evidence emitted success", result)
				}
				return
			}
			var output map[string]any
			if result.code != ExitOK || json.Unmarshal([]byte(result.stdout), &output) != nil || output["schema"] != observation.ProvisioningInventorySchema || output["gcloudVersion"] != "586.0.0" || len(output["scope"].([]any)) != 12 {
				t.Fatal("scoped inventory missing", result)
			}
			hasRole := false
			for _, kind := range output["scope"].([]any) {
				if kind == "iam.custom-role" {
					hasRole = true
				}
			}
			if !hasRole {
				t.Fatal("escrow role collision scope missing")
			}
		})
	}
}

func TestProvisioningPreflightRejectsInvalidInputsBeforeDiscovery(t *testing.T) {
	calls := 0
	observer := provisioningObserverFunc(func(context.Context, gcp.ProvisioningReadRequest) (observation.ProvisioningInventory, error) {
		calls++
		return observation.ProvisioningInventory{}, errors.New("must not run")
	})
	for _, args := range [][]string{
		{"provision", "preflight", "--manifest", "testdata/manifest-disposable.json", "--account", fixtureAccount},
		{"provision", "preflight", "--manifest", provisioningCLIManifest(t)},
		{"provision", "apply"},
	} {
		result := runCLI(t, Providers{Provisioning: observer}, fixedNow, args...)
		if result.code == ExitOK || calls != 0 {
			t.Fatal("invalid request reached discovery", result)
		}
	}
}

func TestProvisioningPreflightPropagatesCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{})
	observer := provisioningObserverFunc(func(ctx context.Context, _ gcp.ProvisioningReadRequest) (observation.ProvisioningInventory, error) {
		close(started)
		<-ctx.Done()
		return observation.ProvisioningInventory{}, ctx.Err()
	})
	var stdout, stderr bytes.Buffer
	done := make(chan int, 1)
	path := provisioningCLIManifest(t)
	go func() {
		done <- Run([]string{"provision", "preflight", "--manifest", path, "--account", fixtureAccount, "--json"}, &stdout, &stderr, Environment{Context: ctx, Getenv: func(string) string { return "" }, HomeDir: func() (string, error) { return "", nil }, Now: func() time.Time { return fixedNow }}, Providers{Provisioning: observer})
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("discovery did not start")
	}
	cancel()
	select {
	case code := <-done:
		if code != ExitPreconditionFailed || stdout.Len() != 0 {
			t.Fatal("canceled discovery emitted inventory", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("discovery ignored cancellation")
	}
}
