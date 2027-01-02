// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func plannedCostFixture(t *testing.T, mutate ...func(map[string]any)) (provision.Plan, observation.ProvisioningInventory, PricingCatalog) {
	return plannedCostFixtureOptions(t, false, mutate...)
}
func plannedCostFixtureOptions(t *testing.T, withMetadata bool, mutate ...func(map[string]any)) (provision.Plan, observation.ProvisioningInventory, PricingCatalog) {
	return plannedCostFixtureWithExecutor(t, withMetadata, testBootstrapReview(), mutate...)
}

// testBootstrapExecutable stands in for the reviewed ctrldb-bootstrap; the
// VM's first-boot script and the upload stage pin its SHA-256.
var testBootstrapExecutable = append([]byte{0x7f, 'E', 'L', 'F', 2, 1}, make([]byte, 58)...)

func testBootstrapReview() *provision.HostExecutorReview {
	pin := func(c string) string { return strings.Repeat(c, 64) }
	return &provision.HostExecutorReview{Schema: "HostExecutorReviewV1", Version: "0.1.1-dev", BootstrapSHA256: backupHash(testBootstrapExecutable), ArchiveSHA256: pin("d"), BundleSHA256: pin("e"), ReleaseKeySHA256: pin("f"), SignatureSHA256: pin("1"), Files: 3}
}
func plannedCostFixtureWithExecutor(t *testing.T, withMetadata bool, executor *provision.HostExecutorReview, mutate ...func(map[string]any)) (provision.Plan, observation.ProvisioningInventory, PricingCatalog) {
	t.Helper()
	client, sdk, request, _ := publicBootSourceClient(t)
	source, err := client.ObservePublicBootSource(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	original := plannedSourceFixture(t, source)
	var saved struct {
		Manifest map[string]any `json:"manifest"`
	}
	if err := json.Unmarshal(original.JSON(), &saved); err != nil {
		t.Fatal(err)
	}
	saved.Manifest["spec"].(map[string]any)["host"].(map[string]any)["machineType"] = "e2-standard-2"
	for _, change := range mutate {
		change(saved.Manifest)
	}
	raw, err := json.Marshal(saved.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := config.DecodeManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.ProvisioningConfigurationFromManifest(doc)
	if err != nil {
		t.Fatal(err)
	}
	provider := func(path string) string { return "projects/" + cfg.Project() + "/" + path }
	seed := observation.Seed{Account: request.Account, Project: cfg.Project(), Region: cfg.Region(), Zone: cfg.Zone(), ObservedAt: fixedClock(), ValidUntil: fixedClock().Add(5 * time.Minute), Schemas: observation.ProvisioningSchemas(), Exhaustive: true,
		Regions:      []observation.Region{{Name: cfg.Region(), Availability: observation.AvailabilityUp, ProviderID: provider("regions/" + cfg.Region())}},
		Zones:        []observation.Zone{{Name: cfg.Zone(), Region: cfg.Region(), Availability: observation.AvailabilityUp, ProviderID: provider("zones/" + cfg.Zone())}},
		MachineTypes: []observation.MachineType{{Name: cfg.MachineType(), Zone: cfg.Zone(), GuestCPUs: 2, MemoryMiB: 8192, ProviderID: "https://www.googleapis.com/compute/v1/projects/" + cfg.Project() + "/zones/" + cfg.Zone() + "/machineTypes/" + cfg.MachineType()}}}
	for _, name := range observation.ProvisioningInventoryAPIs() {
		seed.APIs = append(seed.APIs, observation.APIService{Name: name, State: observation.APIEnabled})
	}
	accounts, _ := provision.PrerequisiteServiceAccounts(cfg)
	for i, account := range accounts {
		seed.Resources = append(seed.Resources, observation.Resource{Kind: observation.ResourceServiceAccount, Name: account, Project: cfg.Project(), Location: "global", ProviderID: "projects/" + cfg.Project() + "/serviceAccounts/" + account, ImmutableID: fmt.Sprintf("1%020d", i)})
	}
	inventory, err := observation.NewProvisioningInventory(seed, cfg.Revision())
	if err != nil {
		t.Fatal(err)
	}
	var metadata json.RawMessage
	if withMetadata {
		scriptResponse(t, sdk, "compute_project-info_describe", projectBootFixture, 0)
		scriptResponse(t, sdk, "compute_project-zonal-metadata_describe", `{"fingerprint":"YWJjZA==","zone":"https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a"}`, 0)
		observed, err := client.ObserveBootMetadata(context.Background(), request.Account, cfg.Project(), cfg.Zone())
		if err != nil {
			t.Fatal(err)
		}
		metadata = observed.JSON()
	}
	var recovery json.RawMessage
	if testRecoverySource != nil {
		recovery = testRecoverySource(cfg, request.Account, fixedClock())
	}
	plan, err := provision.Compile(provision.Request{RecoverySource: recovery, HostExecutor: executor, BootMetadata: metadata, Configuration: cfg, Inventory: inventory, Account: request.Account, Now: fixedClock(), BootImage: source.Pin().JSON(), PublicBootSource: source.JSON()})
	if err != nil {
		t.Fatal(err)
	}
	base, baseAt := componentCatalog(t)
	quote, err := base.SelectInfrastructure(pricing.ZonalBalancedDisk, baseAt)
	if err != nil {
		t.Fatal(err)
	}
	skus := []any{}
	for i, profile := range []struct {
		description, family, group, unit, base string
		factor                                 int64
	}{
		{"E2 Instance Core running in Fictional Location", "Compute", "CPU", "h", "s", 3600},
		{"E2 Instance Ram running in Fictional Location", "Compute", "RAM", "GiBy.h", "By.s", 3600 * (1 << 30)},
		{"Balanced PD Capacity", "Storage", "SSD", "GiBy.mo", "By.s", 2783138807808000},
	} {
		var sku map[string]any
		if err := json.Unmarshal(quote.quote.JSON(), &sku); err != nil {
			t.Fatal(err)
		}
		ids := []string{"AAAA-AAAA-AAAA", "BBBB-BBBB-BBBB", "CCCC-CCCC-CCCC"}
		sku["name"] = pricing.ComputeCatalogService + "/skus/" + ids[i]
		sku["skuId"] = ids[i]
		sku["description"] = profile.description
		sku["category"] = pricing.CatalogCategory{ServiceDisplayName: "Compute Engine", ResourceFamily: profile.family, ResourceGroup: profile.group, UsageType: "OnDemand"}
		expression := sku["pricingInfo"].([]any)[0].(map[string]any)["pricingExpression"].(map[string]any)
		expression["usageUnit"] = profile.unit
		expression["baseUnit"] = profile.base
		expression["baseUnitConversionFactor"] = profile.factor
		skus = append(skus, sku)
	}
	page, err := json.Marshal(map[string]any{"skus": skus})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := pricing.ParseCatalog(pricing.ComputeCatalogService, []pricing.CatalogPage{{ObservedAt: fixedClock(), Response: page}})
	if err != nil {
		t.Fatal(err)
	}
	catalog := PricingCatalog{catalog: parsed, request: PricingCatalogRequest{Account: request.Account, Project: cfg.Project(), Region: cfg.Region(), Service: pricing.ComputeCatalogService}, projectNumber: "123456789", observedAt: fixedClock(), validUntil: fixedClock().Add(time.Minute)}
	return plan, inventory, catalog
}

func TestPlannedInfrastructureCostScopeExpiryAndSubtotal(t *testing.T) {
	plan, inventory, catalog := plannedCostFixture(t)
	at := fixedClock()
	cost, err := bindPlannedInfrastructureCost(plan, inventory, catalog, 3600, at, at.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if !cost.FreshFor(plan, at) || cost.FreshFor(plan, at.Add(time.Minute)) || cost.FreshFor(provision.Plan{}, at) {
		t.Fatal("cost escaped plan or quote deadline")
	}
	var receipt struct {
		Complete   bool              `json:"completeDeploymentEstimate"`
		Scope      string            `json:"scope"`
		Total      int64             `json:"subtotalMicros"`
		Components []json.RawMessage `json:"components"`
	}
	if err := json.Unmarshal(cost.JSON(), &receipt); err != nil {
		t.Fatal(err)
	}
	// Synthetic rates: 2 CPU*$0.10 +8 GiB*$0.10 +120 GiB*$0.10/720h,
	// with boot and data disk charges independently rounded upward.
	if receipt.Complete || receipt.Scope != "compute-and-disks-only" || receipt.Total != 1016667 || len(receipt.Components) != 4 {
		t.Fatal("incorrect subtotal", receipt)
	}
	copy := cost.JSON()
	copy[0] = 0
	if !json.Valid(cost.JSON()) {
		t.Fatal("mutable receipt")
	}
	for _, mutate := range []func(*PricingCatalog){
		func(c *PricingCatalog) { c.request.Account = "other@example.invalid" }, func(c *PricingCatalog) { c.request.Project = "other-project" }, func(c *PricingCatalog) { c.request.Region = "us-east1" }, func(c *PricingCatalog) { c.validUntil = at },
	} {
		changed := catalog
		mutate(&changed)
		result, err := bindPlannedInfrastructureCost(plan, inventory, changed, 3600, at, at.Add(time.Minute))
		if err == nil || result.JSON() != nil {
			t.Fatal("foreign or stale quote accepted")
		}
	}
}

// Keep the sanitized plan rejection visible: drift and unsupported usage need
// different operator remedies. A failed binding must never fetch prices or
// return a partial receipt, and both typed failure boundaries must survive.
func TestPlannedInfrastructureCostExplainsInventoryRejectionBeforePricing(t *testing.T) {
	plan, _, _ := plannedCostFixture(t)
	client, sdk := testReadClient(t, "valid", 5*time.Second)
	cost, err := client.ObservePlannedInfrastructureCost(context.Background(), plan, 3600)
	var readError *ReadError
	if !errors.As(err, &readError) || readError.Kind() != ReadFailureIdentity || !errors.Is(err, provision.ErrPlanRejected) || !strings.Contains(err.Error(), "a target already exists; explicit adoption is required") {
		t.Fatalf("lost actionable, typed inventory failure: %v", err)
	}
	if len(cost.JSON()) != 0 {
		t.Fatal("rejected inventory returned pricing")
	}
	commands, err := os.ReadFile(filepath.Join(sdk, "commands.log"))
	if err != nil || !strings.Contains(string(commands), "compute instances list") {
		t.Fatal("inventory was not observed", err)
	}
	// The inventory rejection above is returned before any pricing catalog
	// page is requested.
	for _, request := range client.googleIdentity.base.(*gcloudEmulation).sent() {
		if request.URL.Host == "cloudbilling.googleapis.com" {
			t.Fatal("rejected inventory reached pricing catalog", request.URL.Path)
		}
	}
}

// The inventory is the pricing basis as observed: its derived quantities stay
// valid with the price quote, past the inventory's own resource-evidence
// window, but never past the quote or the plan.
func TestPlannedInfrastructureCostOutlivesInventoryWindowWithQuote(t *testing.T) {
	plan, inventory, catalog := plannedCostFixture(t)
	at := fixedClock()
	later := inventory.ValidUntil().Add(time.Minute)
	catalog.validUntil = later.Add(time.Minute)
	cost, err := bindPlannedInfrastructureCost(plan, inventory, catalog, 3600, at, catalog.validUntil)
	if err != nil {
		t.Fatal(err)
	}
	if inventory.FreshAt(later) || !cost.FreshFor(plan, later) || cost.FreshFor(plan, catalog.validUntil) {
		t.Fatal("pricing basis bound to the wrong deadline")
	}
}

func TestReadClientPricingLifetimeBounds(t *testing.T) {
	base := ReadClientOptions{GcloudPath: "/bin/false", SearchPath: "/bin", Home: t.TempDir(), CloudSDKConfig: t.TempDir(), Locale: "C.UTF-8", CommandTimeout: time.Second, EvidenceTTL: time.Minute, Clock: fixedClock}
	for name, ttl := range map[string]time.Duration{"negative": -time.Second, "below evidence": time.Second, "above maximum": observation.MaxPricingEvidenceLifetime + time.Second} {
		options := base
		options.PricingEvidenceTTL = ttl
		if _, err := NewReadClient(options); err == nil {
			t.Fatalf("%s pricing lifetime accepted", name)
		}
	}
	if (&ReadClient{evidenceTTL: time.Minute}).pricingLifetime() != time.Minute || (&ReadClient{evidenceTTL: time.Minute, pricingTTL: time.Hour}).pricingLifetime() != time.Hour {
		t.Fatal("pricing lifetime fallback")
	}
}
