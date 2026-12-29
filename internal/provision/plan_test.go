// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

func requestFixture(t testing.TB) (Request, observation.Seed) {
	t.Helper()
	return requestFixtureWith(t, func(text string) string { return text })
}

func requestFixtureWith(t testing.TB, edit func(string) string) (Request, observation.Seed) {
	t.Helper()
	content, err := os.ReadFile("../config/testdata/manifest-v1alpha1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(edit(string(content)), "    target: three-member", "    target: single-member", 1)
	text = strings.Replace(text, "    subnet: ctrldb-staging\n", "    subnet: ctrldb-staging\n    networkProvisioning: {cidr: 10.20.0.0/24, router: ctrldb-staging-router, nat: ctrldb-staging-nat}\n", 1)
	doc, err := config.DecodeManifest([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	target, err := config.ProvisioningConfigurationFromManifest(doc)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 9, 16, 0, 0, 0, 0, time.UTC)
	provider := func(path string) string { return "projects/" + target.Project() + "/" + path }
	seed := observation.Seed{Account: "operator@example.invalid", Project: target.Project(), Region: target.Region(), Zone: target.Zone(), ObservedAt: now, ValidUntil: now.Add(5 * time.Minute), Schemas: observation.ProvisioningSchemas(), Exhaustive: true,
		Regions:      []observation.Region{{Name: target.Region(), Availability: observation.AvailabilityUp, ProviderID: provider("regions/" + target.Region())}},
		Zones:        []observation.Zone{{Name: target.Zone(), Region: target.Region(), Availability: observation.AvailabilityUp, ProviderID: provider("zones/" + target.Zone())}},
		MachineTypes: []observation.MachineType{{Name: target.MachineType(), Zone: target.Zone(), GuestCPUs: 2, MemoryMiB: 4096, ProviderID: provider("zones/" + target.Zone() + "/machineTypes/" + target.MachineType())}},
	}
	for _, name := range observation.ProvisioningInventoryAPIs() {
		seed.APIs = append(seed.APIs, observation.APIService{Name: name, State: observation.APIEnabled})
	}
	seed.Resources = append(seed.Resources, prerequisiteIdentityResources(target)...)
	inventory, err := observation.NewProvisioningInventory(seed, target.Revision())
	if err != nil {
		t.Fatal(err)
	}
	return Request{Configuration: target, Inventory: inventory, Account: seed.Account, Now: now, HostExecutor: testHostExecutor()}, seed
}

// testHostExecutor is a synthetic, valid release review: the VM's first-boot
// script pins its bootstrap SHA-256, so an appliable plan always carries one.
func testHostExecutor() *HostExecutorReview {
	pin := func(c string) string { return strings.Repeat(c, 64) }
	return &HostExecutorReview{Schema: "HostExecutorReviewV1", Version: "0.1.1-dev", BootstrapSHA256: pin("c"), ArchiveSHA256: pin("d"), BundleSHA256: pin("e"), ReleaseKeySHA256: pin("f"), SignatureSHA256: pin("1"), Files: 3}
}

// prerequisiteIdentityResources are the existing manifest service
// accounts a plan requires, as discovery reports them.
func prerequisiteIdentityResources(c config.ProvisioningConfiguration) []observation.Resource {
	accounts, _ := PrerequisiteServiceAccounts(c)
	var resources []observation.Resource
	for i, account := range accounts {
		resources = append(resources, observation.Resource{Kind: observation.ResourceServiceAccount, Name: account, Project: c.Project(), Location: "global",
			ProviderID: "projects/" + c.Project() + "/serviceAccounts/" + account, ImmutableID: fmt.Sprintf("1%020d", i)})
	}
	return resources
}

func TestPlanRefusesMissingApplicationServiceAccount(t *testing.T) {
	request, seed := requestFixture(t)
	if _, err := Compile(request); err != nil {
		t.Fatal("plan with existing application identity refused", err)
	}
	seed.Resources = slices.DeleteFunc(seed.Resources, func(r observation.Resource) bool { return r.Kind == observation.ResourceServiceAccount })
	inventory, err := observation.NewProvisioningInventory(seed, request.Configuration.Revision())
	if err != nil {
		t.Fatal(err)
	}
	request.Inventory = inventory
	if _, err := Compile(request); err == nil || !strings.Contains(err.Error(), "application service account example-api@example-project.iam.gserviceaccount.com does not exist") {
		t.Fatal("plan accepted a missing application identity", err)
	}
}

func TestDeploymentPlanPinsCompleteManifestAndCannotAuthorizeApply(t *testing.T) {
	request, _ := requestFixture(t)
	plan, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	var wire planWire
	if err := json.Unmarshal(plan.JSON(), &wire); err != nil {
		t.Fatal(err)
	}
	if wire.WorkflowID != domain.ProvisioningWorkflowID {
		t.Fatal("production plan lost workflow binding")
	}
	if wire.MutationReady || len(wire.Blockers) == 0 || string(wire.Manifest) != string(request.Configuration.Manifest().JSON()) || wire.InventoryRevision != request.Inventory.Revision() {
		t.Fatal("plan lost safety or input binding")
	}
	seen := map[string]bool{}
	for _, resource := range wire.Resources {
		seen[resource.ID] = true
	}
	for i, step := range wire.Steps {
		if strings.Contains(step.ID, "wipe") || strings.Contains(step.ID, "t8") {
			t.Fatal("deferred harness dependency leaked into deployment")
		}
		if i > 0 && (len(step.After) != 1 || step.After[0] != wire.Steps[i-1].ID) {
			t.Fatal("step ordering is ambiguous")
		}
		for _, id := range step.Targets {
			if !seen[id] {
				t.Fatal("step has an unknown target")
			}
		}
	}
	if !seen["instance"] || !seen["backup"] || !seen["dr-backup"] {
		t.Fatal("deployment omitted database or protected storage")
	}
	digest := wire.DocumentSHA256
	wire.DocumentSHA256 = ""
	encoded, _ := json.Marshal(wire)
	sum := sha256.Sum256(encoded)
	if digest != hex.EncodeToString(sum[:]) {
		t.Fatal("document hash misses reviewed contents")
	}
	copy := plan.JSON()
	copy[0] = '!'
	if plan.JSON()[0] != '{' {
		t.Fatal("plan leaks mutable bytes")
	}
}

func TestDeploymentPlanRejectsStaleForeignUnavailableOrExistingTargets(t *testing.T) {
	for _, fault := range []string{"stale", "foreign account", "foreign manifest", "machine absent", "machine deprecated", "existing instance", "existing bucket other region", "overlapping range other network", "overlapping restore secondary range"} {
		t.Run(fault, func(t *testing.T) {
			request, seed := requestFixture(t)
			hash := request.Configuration.Revision()
			switch fault {
			case "stale":
				request.Now = seed.ValidUntil
			case "foreign account":
				request.Account = "foreign@example.invalid"
			case "foreign manifest":
				hash = strings.Repeat("b", 64)
			case "machine absent":
				seed.MachineTypes = nil
			case "machine deprecated":
				seed.MachineTypes[0].Deprecated = true
			case "existing instance":
				seed.Resources = []observation.Resource{{Kind: observation.ResourceInstance, Name: request.Configuration.Instance(), Project: seed.Project, Location: seed.Zone, ProviderID: "projects/" + seed.Project + "/zones/" + seed.Zone + "/instances/" + request.Configuration.Instance()}}
			case "existing bucket other region":
				seed.Resources = []observation.Resource{{Kind: observation.ResourceBucket, Name: "example-project-ctrldb-backups", Project: seed.Project, Location: "us-east1", ProviderID: "projects/" + seed.Project + "/global/storage.bucket/example-project-ctrldb-backups", ImmutableID: "1700000000000000001"}}
			case "overlapping range other network":
				// A leftover subnet of another network and region still blocks the range.
				seed.SubnetRanges = append(seed.SubnetRanges, observation.SubnetRange{Name: "leftover", Project: seed.Project, Region: "us-east1", CIDR: wideningPrefix(t, request.Configuration.NetworkCIDR()), ProviderID: "projects/" + seed.Project + "/regions/us-east1/subnetworks/leftover"})
			case "overlapping restore secondary range":
				restore, err := restoreSubnetSpec(request.Configuration)
				if err != nil {
					t.Fatal(err)
				}
				seed.SubnetRanges = append(seed.SubnetRanges, observation.SubnetRange{Name: "leftover", Project: seed.Project, Region: seed.Region, CIDR: restore.CIDR, Secondary: true, ProviderID: "projects/" + seed.Project + "/regions/" + seed.Region + "/subnetworks/leftover"})
			}
			inventory, err := observation.NewProvisioningInventory(seed, hash)
			if err != nil {
				t.Fatal(err)
			}
			request.Inventory = inventory
			_, err = Compile(request)
			if err == nil {
				t.Fatal("unsafe deployment plan accepted")
			}
			if strings.HasPrefix(fault, "overlapping") && !strings.Contains(err.Error(), "overlaps existing project subnet leftover") {
				t.Fatal("overlap not named", err)
			}
		})
	}
}

// The /16 containing a planned range overlaps it without being equal.
func wideningPrefix(t *testing.T, cidr string) string {
	t.Helper()
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil || prefix.Bits() < 16 {
		t.Fatal("fixture range", cidr)
	}
	return netip.PrefixFrom(prefix.Addr(), 16).Masked().String()
}

func TestDeploymentPlanAcceptsDisjointProjectSubnetRanges(t *testing.T) {
	request, seed := requestFixture(t)
	seed.SubnetRanges = append(seed.SubnetRanges, observation.SubnetRange{Name: "unrelated", Project: seed.Project, Region: seed.Region, CIDR: "192.168.250.0/24", ProviderID: "projects/" + seed.Project + "/regions/" + seed.Region + "/subnetworks/unrelated"})
	inventory, err := observation.NewProvisioningInventory(seed, request.Configuration.Revision())
	if err != nil {
		t.Fatal(err)
	}
	request.Inventory = inventory
	if _, err := Compile(request); err != nil {
		t.Fatal("disjoint project subnet blocked the plan", err)
	}
}

func TestDeploymentPlanRejectsDuplicateGlobalBucketAcrossLocations(t *testing.T) {
	request, _ := requestFixture(t)
	manifest := strings.Replace(string(request.Configuration.Manifest().JSON()), "example-project-ctrldb-dr", "example-project-ctrldb-backups", 1)
	document, err := config.DecodeManifest([]byte(manifest))
	if err != nil {
		t.Fatal(err)
	}
	target, err := config.ProvisioningConfigurationFromManifest(document)
	if err != nil {
		t.Fatal(err)
	}
	resources, err := desiredResources(target)
	if err != nil {
		t.Fatal(err)
	}
	_, seed := requestFixture(t)
	request.Configuration = target
	request.Inventory, err = observation.NewProvisioningInventory(seed, target.Revision())
	if err != nil {
		t.Fatal(err)
	}
	if len(resources) == 0 {
		t.Fatal("fixture lost resources")
	}
	if _, err := Compile(request); err == nil {
		t.Fatal("same global bucket allocated twice")
	}
}

func TestDeploymentPlanDistinguishesNATParentRouter(t *testing.T) {
	request, seed := requestFixture(t)
	seed.Resources = append(seed.Resources, observation.Resource{Kind: observation.ResourceNAT, Name: request.Configuration.NAT(), Project: seed.Project, Location: seed.Region, ProviderID: "projects/" + seed.Project + "/regions/" + seed.Region + "/routers/other-router/nats/" + request.Configuration.NAT()})
	inventory, err := observation.NewProvisioningInventory(seed, request.Configuration.Revision())
	if err != nil {
		t.Fatal(err)
	}
	request.Inventory = inventory
	if _, err := Compile(request); err != nil {
		t.Fatal("different router treated as the requested NAT", err)
	}
}

func TestDeploymentReviewBindsRenderedStorageOrReportsUnsupportedProfile(t *testing.T) {
	for _, unsupported := range []bool{false, true} {
		request, seed := requestFixture(t)
		var manifest map[string]any
		if err := json.Unmarshal(request.Configuration.Manifest().JSON(), &manifest); err != nil {
			t.Fatal(err)
		}
		spec := manifest["spec"].(map[string]any)
		spec["mongodb"].(map[string]any)["imageDigest"] = strings.SplitN(host.MongoImage, "@", 2)[1]
		pbm := spec["pbm"].(map[string]any)
		pbm["imageDigest"] = strings.SplitN(host.PBMImage, "@", 2)[1]
		pbm["backup"].(map[string]any)["parallelCollections"] = 1
		if unsupported {
			pbm["prefix"] = "backups/../other"
		}
		encoded, err := json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := config.DecodeManifest(encoded)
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
		if _, err := Parse(plan.JSON()); err != nil {
			t.Fatal("rendered storage review cannot be read", err)
		}
		var wire planWire
		if err = json.Unmarshal(plan.JSON(), &wire); err != nil {
			t.Fatal(err)
		}
		blocked := strings.Contains(strings.Join(wire.Blockers, "\n"), "outside the supported provisioned profile")
		if wire.MutationReady || blocked != unsupported {
			t.Fatal("storage readiness misrepresented")
		}
		if unsupported {
			if len(wire.PBMStorage) != 0 || wire.PBMStorageSHA256 != "" {
				t.Fatal("unsupported configuration rendered")
			}
			continue
		}
		expected, err := host.RenderProvisionedPBMStorage(request.Configuration)
		if err != nil {
			t.Fatal(err)
		}
		if string(wire.PBMStorage) != string(expected.JSON()) || wire.PBMStorageSHA256 != expected.SHA256() {
			t.Fatal("reviewed storage does not match host renderer")
		}
		// A valid plan digest must include both the rendered configuration and its binding.
		digest := wire.DocumentSHA256
		wire.DocumentSHA256 = ""
		original, _ := json.Marshal(wire)
		sum := sha256.Sum256(original)
		if digest != hex.EncodeToString(sum[:]) {
			t.Fatal("review digest mismatch")
		}
		wire.PBMStorage = json.RawMessage(`{"storage":{"type":"filesystem"}}`)
		changed, _ := json.Marshal(wire)
		sum = sha256.Sum256(changed)
		if digest == hex.EncodeToString(sum[:]) {
			t.Fatal("storage alteration retained review digest")
		}
	}
}
