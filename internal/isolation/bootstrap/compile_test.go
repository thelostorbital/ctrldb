// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"bytes"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

func TestCompileProducesCompleteWFTestPlan(t *testing.T) {
	t.Parallel()

	compiled := mustCompile(t, validCompileRequest(t))
	wantSteps := []string{
		"k1a-audit-handoff", "bootstrap-owner-election", "k2-control-bucket", "k2l-bootstrap-lock", "k2h-lock-adoption",
		"k1b-audit-retention-lock", "k3-bucket-iam", "k4-seed-control", "k5-lock-continuity",
		"t1-network", "t2-subnet", "t3-nat", "t4-firewall", "t5-identities", "t6-control-prefix",
		"t7-nightly-wipe", "t8-isolation-gate", "terminal-lock-release",
	}
	intents := compiled.Intents()
	if len(intents) != len(wantSteps) {
		t.Fatalf("len(Intents()) = %d; want %d", len(intents), len(wantSteps))
	}
	for index, want := range wantSteps {
		if intents[index].StepID != want {
			t.Errorf("Intents()[%d].StepID = %q; want %q", index, intents[index].StepID, want)
		}
		if intents[index].ExecutingIdentity != domain.IdentityHuman || intents[index].TimeoutSeconds <= 0 ||
			len(intents[index].Preconditions) == 0 || len(intents[index].Verification) == 0 ||
			intents[index].Compensation == "" {
			t.Errorf("Intents()[%d] lacks required execution metadata: %#v", index, intents[index])
		}
	}
	t8 := intents[len(intents)-2]
	if t8.Kind != IntentIsolationGate || t8.Transition == nil ||
		t8.Transition.FromBootstrapPhase != "pending" || t8.Transition.FromTestUsability != "unusable" ||
		t8.Transition.ToBootstrapPhase != "open" || t8.Transition.ToTestUsability != "usable" {
		t.Fatalf("T8 transition = %#v; want pending/unusable to open/usable", t8.Transition)
	}
	steps := compiled.ExecutionContract().Steps()
	if steps[len(steps)-2].Effect != domain.StepEffectRead {
		t.Errorf("T8 effect = %q; want read", steps[len(steps)-2].Effect)
	}
	for index := 0; index < len(steps); index++ {
		if index == len(steps)-2 {
			continue
		}
		if steps[index].Effect != domain.StepEffectMutation {
			t.Errorf("step %q effect = %q; want mutation", steps[index].ID, steps[index].Effect)
		}
	}

	desired := compiled.DesiredState()
	if desired.NamePrefix != "ctrldb-test-" || desired.Project != testProject || desired.Region != testRegion || desired.Zone != testZone {
		t.Fatalf("DesiredState() lost explicit provider or ownership choices: %#v", desired)
	}
	if desired.OperatorSupportRole != operatorSupportRoleName || desired.DestructiveSupportRole != destructiveSupportRoleName ||
		desired.SubnetUserRole != subnetUserRoleName {
		t.Fatalf("DesiredState() lost split least-privilege roles: %#v", desired)
	}
	iam := desired.IAMIdentities
	if iam.CatalogVersion != iamCatalogVersion || iam.Principals.Human.Member != "user:"+testAccount ||
		iam.Principals.CI.Member != desired.CIPrincipal || len(iam.Roles) != 5 ||
		len(iam.ProjectBindings) != 12 || len(iam.SubnetBindings) != 1 || len(iam.ServiceAccountBindings) != 5 ||
		iam.Roles[0].ID != operatorRoleName || !slices.Equal(iam.Roles[0].Permissions, iamOperatorPermissions) ||
		iam.ProjectBindings[0].Condition == nil || !strings.Contains(iam.ProjectBindings[0].Condition.Expression, desired.NamePrefix) {
		t.Fatalf("T5 IAM desired state is incomplete: %#v", iam)
	}
	wipe := desired.NightlyWipe
	if wipe.RunJob.ImageReference != "us-central1-docker.pkg.dev/example-project/ctrldb/ctrldb-wipe@sha256:"+strings.Repeat("2", 64) ||
		wipe.RunJob.Command != WipeJobCommand || wipe.RunJob.TaskCount != 1 || wipe.RunJob.Parallelism != 1 ||
		wipe.RunJob.MaxRetries != 0 || wipe.RunJob.TaskTimeoutSeconds != 180 || wipe.RunJob.CPU != "1" || wipe.RunJob.Memory != "512Mi" ||
		!slices.Equal(wipe.RunJob.Args, []string{"--mode=test-wipe", "--project=example-project", "--account=ctrldb-test-wipe@example-project.iam.gserviceaccount.com", "--environment=disposable-test", "--control-bucket=example-project-ctrldb-state", "--max-lifetime-seconds=28800"}) {
		t.Fatalf("T7 Run desired state is incomplete: %#v", wipe.RunJob)
	}
	if wipe.Scheduler.ScheduleUTC != WipeScheduleUTC || wipe.Scheduler.TimeZone != WipeSchedulerTimeZone ||
		wipe.Scheduler.URI != WipeRunJobsV2Endpoint+"projects/example-project/locations/us-central1/jobs/ctrldb-test-wipe:run" ||
		wipe.Scheduler.HTTPMethod != WipeSchedulerHTTPMethod || wipe.Scheduler.OAuthScope != WipeOAuthScope ||
		wipe.Scheduler.OAuthServiceAccount != desired.WipePrincipal || wipe.Scheduler.AttemptDeadlineSeconds != 300 || wipe.Scheduler.RetryCount != 0 {
		t.Fatalf("T7 Scheduler desired state is incomplete: %#v", wipe.Scheduler)
	}
	if wipe.FirstRun.ExpectedRunNumber != 1 || wipe.FirstRun.ExpectedDisposition != WipeFirstRunDisposition ||
		wipe.FirstRun.ExpectedDeletionCount != 0 || !wipe.FirstRun.RequireTerminalSuccess || !wipe.FirstRun.RequireCreateOnlyResult ||
		wipe.Compensation.AutomaticDeleteEnabled || wipe.Compensation.UpdatePolicy != WipeNoUpdatePolicy ||
		wipe.Compensation.AdoptionPolicy != WipeNoAdoptionPolicy ||
		!slices.Equal(wipe.Compensation.DeleteOrder, []string{"test-wipe-scheduler", "test-wipe-job"}) {
		t.Fatalf("T7 first-run or compensation contract is incomplete: %#v", wipe)
	}
	resourceIDs := make(map[string]struct{})
	for _, resource := range compiled.DesiredResources() {
		if resource.Permanence != PermanentSingleton {
			t.Errorf("resource %q permanence = %q; want permanent singleton", resource.ID, resource.Permanence)
		}
		resourceIDs[resource.ID] = struct{}{}
	}
	for _, roleID := range []string{"test-operator-support-role", "test-destructive-support-role", "test-subnet-user-role"} {
		if _, present := resourceIDs[roleID]; !present {
			t.Errorf("DesiredResources() lacks %q", roleID)
		}
	}
	if got := compiled.CleanupCapabilities(); !slices.Equal(got, isolation.InitialCleanupCapabilities()) {
		t.Fatalf("CleanupCapabilities() = %v; want %v", got, isolation.InitialCleanupCapabilities())
	}
	if compiled.Plan().PointOfNoReturn != "k1b-audit-retention-lock" || compiled.Risks().ExpectedDowntimeSeconds != 0 ||
		compiled.Risks().ProductionExposure != "none" {
		t.Fatal("compiled review surface lost the retention boundary or safety summary")
	}
	if compiled.Plan().PointOfNoReturnTrigger != domain.PointOfNoReturnMutationObserved {
		t.Fatalf("point-of-no-return trigger = %q; want mutation-observed", compiled.Plan().PointOfNoReturnTrigger)
	}

	encoded := mustCanonical(t, compiled)
	parsed, err := ParseCompiledPlan(encoded)
	if err != nil {
		t.Fatalf("ParseCompiledPlan() unexpected error: %v", err)
	}
	if !bytes.Equal(encoded, mustCanonical(t, parsed)) || parsed.DocumentHash() != compiled.DocumentHash() {
		t.Fatal("canonical round trip changed bytes or document hash")
	}
}

func TestHarnessFingerprintsBindCompleteIAMDesiredState(t *testing.T) {
	t.Parallel()
	compiled := mustCompile(t, validCompileRequest(t))

	fingerprints, err := HarnessFingerprints(compiled)
	if err != nil {
		t.Fatalf("HarnessFingerprints() unexpected error: %v", err)
	}
	wantIAM, err := harnessFingerprintJSON(compiled.DesiredState().IAMIdentities)
	if err != nil {
		t.Fatal(err)
	}
	legacyRoles := make([]DesiredResource, 0, 2)
	for _, resource := range compiled.DesiredResources() {
		if resource.ID == "test-operator-role" || resource.ID == "test-destructive-role" {
			legacyRoles = append(legacyRoles, resource)
		}
	}
	legacyTwoRoleDigest, err := harnessFingerprintJSON(legacyRoles)
	if err != nil {
		t.Fatal(err)
	}
	if fingerprints.RoleBindings != wantIAM || fingerprints.RoleBindings == legacyTwoRoleDigest {
		t.Fatalf("role/binding fingerprint = %q; want complete IAM digest %q and not legacy digest %q", fingerprints.RoleBindings, wantIAM, legacyTwoRoleDigest)
	}
	second, err := HarnessFingerprints(compiled)
	if err != nil || second != fingerprints {
		t.Fatalf("HarnessFingerprints() is not deterministic: %#v, %v", second, err)
	}
}

func TestRequiredAPIsAreClosedCanonicalAndDetached(t *testing.T) {
	t.Parallel()

	want := []string{
		"artifactregistry.googleapis.com", "cloudresourcemanager.googleapis.com", "cloudscheduler.googleapis.com",
		"compute.googleapis.com", "iam.googleapis.com", "iamcredentials.googleapis.com", "policytroubleshooter.googleapis.com", "run.googleapis.com",
		"secretmanager.googleapis.com", "serviceusage.googleapis.com", "storage.googleapis.com",
	}
	if got := RequiredAPIs(); !slices.Equal(got, want) {
		t.Fatalf("RequiredAPIs() = %v; want %v", got, want)
	}
	got := RequiredAPIs()
	got[0] = "tampered.googleapis.com"
	if RequiredAPIs()[0] != want[0] {
		t.Fatal("RequiredAPIs() exposed mutable package state")
	}
}

func TestCompileIsStableAcrossEquivalentObservationOrdering(t *testing.T) {
	t.Parallel()

	request := validCompileRequest(t)
	seed := validPreflightSeed(testProject, testRegion, testZone, nil, nil, nil)
	slices.Reverse(seed.Schemas)
	slices.Reverse(seed.APIs)
	second, err := observation.NewHarnessPreflight(seed)
	if err != nil {
		t.Fatalf("NewHarnessPreflight(reordered) unexpected error: %v", err)
	}
	if second.Revision() != request.Preflight.Revision() {
		t.Fatal("semantically identical reordered observation changed its content revision")
	}
	request.Preflight = second
	first := mustCompile(t, validCompileRequest(t))
	reordered := mustCompile(t, request)
	if !bytes.Equal(mustCanonical(t, first), mustCanonical(t, reordered)) || first.DocumentHash() != reordered.DocumentHash() {
		t.Fatal("equivalent reordered observation changed canonical plan bytes")
	}
}

func TestCompileBindsObservationWindowWithoutPerturbingContentRevision(t *testing.T) {
	t.Parallel()

	firstRequest := validCompileRequest(t)
	seed := validPreflightSeed(testProject, testRegion, testZone, nil, nil, nil)
	seed.ObservedAt = seed.ObservedAt.Add(15 * time.Second)
	seed.ValidUntil = seed.ValidUntil.Add(15 * time.Second)
	second, err := observation.NewHarnessPreflight(seed)
	if err != nil {
		t.Fatalf("NewHarnessPreflight(shifted window) unexpected error: %v", err)
	}
	if second.Revision() != firstRequest.Preflight.Revision() {
		t.Fatal("observation timestamps perturbed the content-only revision")
	}
	secondRequest := firstRequest
	secondRequest.Preflight = second
	first := mustCompile(t, firstRequest)
	shifted := mustCompile(t, secondRequest)
	if first.DocumentHash() == shifted.DocumentHash() || bytes.Equal(mustCanonical(t, first), mustCanonical(t, shifted)) {
		t.Fatal("freshness window was not bound into the compiled artifact")
	}
}

func TestCompileRejectsStaleOrMismatchedInputs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(*CompileRequest)
		want   error
	}{
		{name: "stale observation", mutate: func(value *CompileRequest) {
			value.CreatedAt = testNow.Add(4 * time.Minute)
			value.ExpiresAt = value.CreatedAt.Add(value.Configuration.PlanValidity())
		}, want: ErrPlanBlocked},
		{name: "manifest project", mutate: func(value *CompileRequest) {
			value.Preflight = validPreflight(t, "other-project", testRegion, testZone, nil, nil, nil)
		}, want: ErrPlanBlocked},
		{name: "manifest region", mutate: func(value *CompileRequest) {
			value.Preflight = validPreflight(t, testProject, "us-east1", "us-east1-b", nil, nil, nil)
		}, want: ErrPlanBlocked},
		{name: "missing configuration", mutate: func(value *CompileRequest) { value.Configuration = zeroHarnessConfiguration() }, want: ErrInvalidCompileRequest},
		{name: "missing preflight", mutate: func(value *CompileRequest) { value.Preflight = observation.HarnessPreflight{} }, want: ErrPlanBlocked},
		{name: "policy mismatch", mutate: func(value *CompileRequest) { value.ApprovedPolicyHash = repeatedHex("c") }, want: ErrPlanBlocked},
		{name: "short validity", mutate: func(value *CompileRequest) { value.ExpiresAt = value.CreatedAt.Add(29 * time.Minute) }, want: ErrInvalidCompileRequest},
		{name: "longer than manifest validity", mutate: func(value *CompileRequest) { value.ExpiresAt = value.CreatedAt.Add(61 * time.Minute) }, want: ErrInvalidCompileRequest},
		{name: "non UTC creation", mutate: func(value *CompileRequest) { value.CreatedAt = value.CreatedAt.In(time.FixedZone("offset", 3600)) }, want: ErrInvalidCompileRequest},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := validCompileRequest(t)
			test.mutate(&request)
			_, err := Compile(request)
			if !errors.Is(err, test.want) {
				t.Fatalf("Compile() error = %v; want %v", err, test.want)
			}
		})
	}
}

func TestCompileRejectsProviderSafetyFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		resources []observation.Resource
		subnets   []observation.SubnetRange
		firewalls []observation.FirewallRule
		disable   string
	}{
		{name: "bucket collision", resources: []observation.Resource{{Kind: observation.ResourceBucket, ImmutableID: "1700000000000000001", Name: "example-project-ctrldb-audit", Project: testProject, Location: "us", ProviderID: provider(testProject, "global", string(observation.ResourceBucket), "example-project-ctrldb-audit")}}},
		{name: "CIDR overlap", subnets: []observation.SubnetRange{{Name: "existing", Project: testProject, Region: testRegion, CIDR: "10.40.0.128/25", ProviderID: provider(testProject, "regions", testRegion, "subnetworks", "existing")}}},
		{name: "public MongoDB", firewalls: []observation.FirewallRule{{
			Name: "public-db", Project: testProject,
			ProviderID: provider(testProject, "global", "firewalls", "public-db"),
			Direction:  "INGRESS", SourceRanges: []string{"0.0.0.0/0"},
			Allowed: []observation.Protocol{{Name: "tcp", Ports: []string{"27017"}}},
		}}},
		{name: "disabled API", disable: "compute.googleapis.com"},
		{name: "unknown API", disable: "absent:compute.googleapis.com"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			seed := validPreflightSeed(testProject, testRegion, testZone, test.resources, test.subnets, test.firewalls)
			for index := range seed.APIs {
				if seed.APIs[index].Name == test.disable {
					seed.APIs[index].State = observation.APIDisabled
				}
			}
			if strings.HasPrefix(test.disable, "absent:") {
				service := strings.TrimPrefix(test.disable, "absent:")
				seed.APIs = slices.DeleteFunc(seed.APIs, func(value observation.APIService) bool { return value.Name == service })
			}
			preflight, err := observation.NewHarnessPreflight(seed)
			if err != nil {
				t.Fatalf("NewHarnessPreflight() unexpected error: %v", err)
			}
			request := validCompileRequest(t)
			request.Preflight = preflight
			_, err = Compile(request)
			if !errors.Is(err, ErrPlanBlocked) {
				t.Fatalf("Compile() error = %v; want ErrPlanBlocked", err)
			}
		})
	}
}

func TestCompileAcceptsAdjacentCIDRBoundary(t *testing.T) {
	t.Parallel()

	adjacent := observation.SubnetRange{
		Name: "adjacent", Project: testProject, Region: testRegion, CIDR: "10.40.1.0/24",
		ProviderID: provider(testProject, "regions", testRegion, "subnetworks", "adjacent"),
	}
	request := validCompileRequest(t)
	request.Preflight = validPreflight(t, testProject, testRegion, testZone, nil, []observation.SubnetRange{adjacent}, nil)
	if _, err := Compile(request); err != nil {
		t.Fatalf("Compile(adjacent CIDR) unexpected error: %v", err)
	}
}

func TestCompileComparesCompleteCollisionIdentity(t *testing.T) {
	t.Parallel()

	otherScope := observation.Resource{
		Kind: observation.ResourceRunJob, Name: "ctrldb-test-wipe", Project: testProject, Location: "us-east1",
		ProviderID: provider(testProject, "regions", "us-east1", string(observation.ResourceRunJob), "ctrldb-test-wipe"),
	}
	request := validCompileRequest(t)
	request.Preflight = validPreflight(t, testProject, testRegion, testZone, []observation.Resource{otherScope}, nil, nil)
	if _, err := Compile(request); err != nil {
		t.Fatalf("Compile(other-scope same name) unexpected error: %v", err)
	}

	exact := otherScope
	exact.Location = testRegion
	exact.ProviderID = provider(testProject, "regions", testRegion, string(observation.ResourceRunJob), exact.Name)
	request.Preflight = validPreflight(t, testProject, testRegion, testZone, []observation.Resource{exact}, nil, nil)
	if _, err := Compile(request); !errors.Is(err, ErrPlanBlocked) {
		t.Fatalf("Compile(exact collision) error = %v; want ErrPlanBlocked", err)
	}
}

func TestCompileRejectsUnresolvedOrAmbiguousPricing(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(*CompileRequest)
	}{
		{name: "unobserved machine", mutate: func(value *CompileRequest) { value.Pricing.MachineType = "n2-standard-2" }},
		{name: "wrong region", mutate: func(value *CompileRequest) { value.Pricing.Region = "us-east1" }},
		{name: "wrong zone", mutate: func(value *CompileRequest) { value.Pricing.Zone = "us-central1-b" }},
		{name: "wrong disk", mutate: func(value *CompileRequest) { value.Pricing.DiskGiB-- }},
		{name: "wrong count", mutate: func(value *CompileRequest) { value.Pricing.Instances-- }},
		{name: "wrong lifetime", mutate: func(value *CompileRequest) { value.Pricing.LifetimeSeconds-- }},
		{name: "wrong currency", mutate: func(value *CompileRequest) { value.Pricing.Currency = "EUR" }},
		{name: "numeric mismatch", mutate: func(value *CompileRequest) { value.Pricing.GuestCPUs++ }},
		{name: "over cost cap", mutate: func(value *CompileRequest) { value.Pricing.EstimatedRunMicros = 25_000_001 }},
		{name: "float precision overflow", mutate: func(value *CompileRequest) { value.Pricing.EstimatedRunMicros = maximumExactMicros + 1 }},
		{name: "negative cost", mutate: func(value *CompileRequest) { value.Pricing.EstimatedRunMicros = -1 }},
		{name: "future price table", mutate: func(value *CompileRequest) { value.Pricing.PriceTableDate = "2026-09-08" }},
		{name: "stale price table", mutate: func(value *CompileRequest) { value.Pricing.PriceTableDate = "2026-08-01" }},
		{name: "missing table revision", mutate: func(value *CompileRequest) { value.Pricing.PriceTableRevision = "" }},
		{name: "missing region coverage", mutate: func(value *CompileRequest) { value.Pricing.PriceTableRegions = nil }},
		{name: "selected region absent from coverage", mutate: func(value *CompileRequest) { value.Pricing.PriceTableRegions = []string{"europe-west1"} }},
		{name: "duplicate region coverage", mutate: func(value *CompileRequest) { value.Pricing.PriceTableRegions = []string{testRegion, testRegion} }},
		{name: "unsorted region coverage", mutate: func(value *CompileRequest) { value.Pricing.PriceTableRegions = []string{testRegion, "asia-south1"} }},
		{name: "missing sources", mutate: func(value *CompileRequest) { value.Pricing.Sources = nil }},
		{name: "non-official source", mutate: func(value *CompileRequest) { value.Pricing.Sources[0].URL = "https://example.invalid/pricing" }},
		{name: "source date mismatch", mutate: func(value *CompileRequest) { value.Pricing.Sources[0].RetrievedAt = "2026-09-06" }},
		{name: "blank source selection", mutate: func(value *CompileRequest) { value.Pricing.Sources[0].Selection = " " }},
		{name: "source selection with control character", mutate: func(value *CompileRequest) {
			value.Pricing.Sources[0].Selection = "machine price\nforeign text"
		}},
		{name: "source selection too long", mutate: func(value *CompileRequest) {
			value.Pricing.Sources[0].Selection = strings.Repeat("x", 513)
		}},
		{name: "component sum mismatch", mutate: func(value *CompileRequest) { value.Pricing.Components.Logging.AmountMicros++ }},
		{name: "component missing basis", mutate: func(value *CompileRequest) { value.Pricing.Components.Storage.Basis = "" }},
		{name: "component basis with control character", mutate: func(value *CompileRequest) {
			value.Pricing.Components.Storage.Basis = "bounded\nusage"
		}},
		{name: "component basis too long", mutate: func(value *CompileRequest) {
			value.Pricing.Components.Storage.Basis = strings.Repeat("x", 513)
		}},
		{name: "component missing source", mutate: func(value *CompileRequest) { value.Pricing.Components.Scheduler.SourceIDs = nil }},
		{name: "component unknown source", mutate: func(value *CompileRequest) { value.Pricing.Components.Run.SourceIDs[0] = "other" }},
		{name: "component duplicate source", mutate: func(value *CompileRequest) {
			value.Pricing.Components.CloudNAT.SourceIDs = []string{"fixture", "fixture"}
		}},
		{name: "negative component", mutate: func(value *CompileRequest) { value.Pricing.Components.TransientVerification.AmountMicros = -1 }},
		{name: "expired pricing", mutate: func(value *CompileRequest) { value.Pricing.ValidUntil = value.CreatedAt }},
		{name: "unknown schema", mutate: func(value *CompileRequest) { value.Pricing.Schema = "pricing/v2" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := validCompileRequest(t)
			test.mutate(&request)
			refreshPricingRevision(t, &request.Pricing)
			if _, err := Compile(request); err == nil {
				t.Fatal("Compile() succeeded; want fail-closed error")
			}
		})
	}
}

func TestCompileRejectsDeprecatedMachineObservation(t *testing.T) {
	t.Parallel()

	seed := validPreflightSeed(testProject, testRegion, testZone, nil, nil, nil)
	seed.MachineTypes[0].Deprecated = true
	preflight, err := observation.NewHarnessPreflight(seed)
	if err != nil {
		t.Fatalf("NewHarnessPreflight(deprecated machine) unexpected error: %v", err)
	}
	request := validCompileRequest(t)
	request.Preflight = preflight
	if _, err := Compile(request); !errors.Is(err, ErrPlanBlocked) {
		t.Fatalf("Compile(deprecated machine) error = %v; want ErrPlanBlocked", err)
	}
}

func TestCompileAcceptsExactIntegerCostBoundary(t *testing.T) {
	t.Parallel()

	request := validCompileRequest(t)
	request.Pricing.Components.Compute.AmountMicros += 20_000_000
	request.Pricing.EstimatedRunMicros = 25_000_000
	refreshPricingRevision(t, &request.Pricing)
	compiled := mustCompile(t, request)
	if compiled.Limits().EstimatedCostMicros != compiled.Limits().MaximumCostMicros {
		t.Fatal("exact micro-USD cap boundary was not preserved")
	}
}

func TestInvalidProvenanceCannotReachCompiler(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(*observation.Seed)
	}{
		{name: "partial schemas", mutate: func(value *observation.Seed) { value.Schemas = value.Schemas[1:] }},
		{name: "unsupported schema", mutate: func(value *observation.Seed) { value.Schemas[0] = "gcloud-560/unsupported-v1" }},
		{name: "wrong-zone machine", mutate: func(value *observation.Seed) { value.MachineTypes[0].Zone = "us-central1-b" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			seed := validPreflightSeed(testProject, testRegion, testZone, nil, nil, nil)
			test.mutate(&seed)
			if _, err := observation.NewHarnessPreflight(seed); !errors.Is(err, observation.ErrInvalidObservation) {
				t.Fatalf("NewHarnessPreflight() error = %v; want ErrInvalidObservation", err)
			}
		})
	}
}

func TestCompiledPlanGettersAreDetached(t *testing.T) {
	t.Parallel()

	compiled := mustCompile(t, validCompileRequest(t))
	original := mustCanonical(t, compiled)
	desired := compiled.DesiredState()
	desired.Labels["managed-by"] = "tampered"
	intents := compiled.Intents()
	intents[0].Dependencies = append(intents[0].Dependencies, "tampered")
	intents[0].ForwardPermissions[0].ResourceName = "tampered"
	intents[0].CompensationPermissions[0].ResourceName = "tampered"
	intents[len(intents)-2].Transition.ToBootstrapPhase = "tampered"
	capabilities := compiled.CleanupCapabilities()
	capabilities[0] = isolation.CleanupCapability("tampered")
	plan := compiled.Plan()
	plan.Steps[0].ID = "tampered"
	permissions := compiled.PermissionEvidence()
	permissions.Grants[0].Granted = false
	pricing := compiled.Pricing()
	pricing.PriceTableRegions[0] = "tampered"
	pricing.Sources[0].URL = "https://cloud.google.com/tampered"
	pricing.Components.Compute.SourceIDs[0] = "tampered"
	if !bytes.Equal(original, mustCanonical(t, compiled)) {
		t.Fatal("detached getter mutation changed compiled plan")
	}
}

func TestStepPermissionsCoverWipeExecutionAndEveryT8Read(t *testing.T) {
	t.Parallel()

	compiled := mustCompile(t, validCompileRequest(t))
	byStep := make(map[string][]string)
	for _, grant := range compiled.PermissionEvidence().Grants {
		if !slices.Contains(byStep[grant.StepID], grant.Permission) {
			byStep[grant.StepID] = append(byStep[grant.StepID], grant.Permission)
		}
	}
	if !slices.Contains(byStep["t7-nightly-wipe"], "run.jobs.run") {
		t.Fatal("T7 omits run.jobs.run required by its first-run verification")
	}
	wantT8 := []string{
		"cloudscheduler.jobs.get", "compute.firewalls.get", "compute.firewalls.list", "compute.networks.get", "compute.networks.list", "compute.routers.get", "compute.routers.list",
		"compute.subnetworks.get", "compute.subnetworks.getIamPolicy", "compute.subnetworks.list", "iam.roles.get", "iam.serviceAccounts.get", "iam.serviceAccounts.getIamPolicy",
		"resourcemanager.projects.getIamPolicy", "run.jobs.get", "storage.buckets.get", "storage.buckets.getIamPolicy",
	}
	if !slices.Equal(byStep["t8-isolation-gate"], wantT8) {
		t.Fatalf("T8 permissions = %v; want %v", byStep["t8-isolation-gate"], wantT8)
	}
}

func zeroHarnessConfiguration() config.HarnessConfiguration { return config.HarnessConfiguration{} }

func TestStepRegistryHasNoRepresentableTestRunOrUnrelatedIntent(t *testing.T) {
	t.Parallel()

	compiled := mustCompile(t, validCompileRequest(t))
	allowed := []IntentKind{
		IntentAuditBootstrap, IntentBootstrapOwner, IntentControlBucket, IntentBootstrapLock, IntentLockAdoption,
		IntentAuditRetention, IntentBucketIAM, IntentSeedControl, IntentLockContinuity,
		IntentNetwork, IntentSubnet, IntentNAT, IntentFirewall, IntentIdentities, IntentControlPrefix,
		IntentNightlyWipe, IntentIsolationGate, IntentLockRelease,
	}
	for _, intent := range compiled.Intents() {
		if !slices.Contains(allowed, intent.Kind) {
			t.Fatalf("compiled pre-T8 intent %q is outside WF-TEST-01", intent.Kind)
		}
	}
	if !reflect.DeepEqual(compiled.CleanupCapabilities(), []isolation.CleanupCapability{
		isolation.CleanupComputeDisks, isolation.CleanupComputeFirewalls, isolation.CleanupComputeInstances,
	}) {
		t.Fatal("compiled cleanup capability set is not the closed initial set")
	}
}

func TestCompileRequiresExactFreshPermissionEvidence(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(*PermissionEvidence)
	}{
		{name: "missing grant", mutate: func(value *PermissionEvidence) { value.Grants = value.Grants[1:] }},
		{name: "extra grant", mutate: func(value *PermissionEvidence) { value.Grants = append(value.Grants, value.Grants[0]) }},
		{name: "denied grant", mutate: func(value *PermissionEvidence) { value.Grants[0].Granted = false }},
		{name: "wrong permission", mutate: func(value *PermissionEvidence) { value.Grants[0].Permission = "storage.buckets.delete" }},
		{name: "wrong identity", mutate: func(value *PermissionEvidence) { value.Grants[0].Identity = domain.IdentityOperator }},
		{name: "wrong principal", mutate: func(value *PermissionEvidence) { value.Grants[0].Principal = "other@example.invalid" }},
		{name: "wrong resource ID", mutate: func(value *PermissionEvidence) { value.Grants[0].ResourceID = "control-bucket" }},
		{name: "parent substituted for child", mutate: func(value *PermissionEvidence) {
			value.Grants[1].ResourceName = "projects/" + testProject
			value.Grants[1].FullResourceName = "//cloudresourcemanager.googleapis.com/projects/" + testProject
			value.Grants[1].ResourceType = "cloudresourcemanager.googleapis.com/Project"
			value.Grants[1].ResourceService = "cloudresourcemanager.googleapis.com"
		}},
		{name: "reordered", mutate: func(value *PermissionEvidence) { value.Grants[0], value.Grants[1] = value.Grants[1], value.Grants[0] }},
		{name: "wrong account", mutate: func(value *PermissionEvidence) { value.Account = "other@example.invalid" }},
		{name: "wrong project", mutate: func(value *PermissionEvidence) { value.Project = "other-project" }},
		{name: "stale", mutate: func(value *PermissionEvidence) { value.ValidUntil = testNow }},
		{name: "unknown schema", mutate: func(value *PermissionEvidence) { value.Schema = "permission-evidence/v3" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := validCompileRequest(t)
			test.mutate(&request.Permissions)
			refreshPermissionRevision(t, &request.Permissions)
			if _, err := Compile(request); !errors.Is(err, ErrPlanBlocked) {
				t.Fatalf("Compile() error = %v; want ErrPlanBlocked", err)
			}
		})
	}
}

func TestCompiledPermissionsMatchFreshEvidence(t *testing.T) {
	t.Parallel()

	request := validCompileRequest(t)
	compiled := mustCompile(t, request)
	if !reflect.DeepEqual(compiled.PermissionEvidence(), request.Permissions) {
		t.Fatal("compiled permission evidence differs from the exact fresh input")
	}
	intents := compiled.Intents()
	want := make([]PermissionRequirement, 0, len(request.Permissions.Grants))
	for _, grant := range request.Permissions.Grants {
		want = append(want, grant.PermissionRequirement)
	}
	got := make([]PermissionRequirement, 0, len(want))
	for _, intent := range intents {
		got = append(got, intent.ForwardPermissions...)
		for _, requirement := range intent.CompensationPermissions {
			if requirement.StepID != intent.StepID || requirement.Identity != intent.ExecutingIdentity {
				t.Fatalf("compensation permission is not attributed to %s", intent.StepID)
			}
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatal("intent forward matrices do not match the exact fresh evidence")
	}
	for _, permission := range compiled.Plan().Permissions {
		matched := false
		for _, grant := range request.Permissions.Grants {
			matched = matched || permission.StepID == grant.StepID && permission.Identity == grant.Identity &&
				permission.Permission == grant.Permission && permission.Granted
		}
		if !matched {
			t.Fatalf("PlanV1 permission is absent from the scoped evidence: %#v", permission)
		}
	}
}

func TestPermissionMatricesUseExactEnforcementScopes(t *testing.T) {
	t.Parallel()

	compiled := mustCompile(t, validCompileRequest(t))
	intents := make(map[string]StepIntent)
	for _, intent := range compiled.Intents() {
		intents[intent.StepID] = intent
	}
	assertTargets := func(stepID, permission string, compensation bool, want ...string) {
		t.Helper()
		matrix := intents[stepID].ForwardPermissions
		if compensation {
			matrix = intents[stepID].CompensationPermissions
		}
		got := make([]string, 0)
		for _, requirement := range matrix {
			if requirement.Permission == permission {
				got = append(got, requirement.ResourceID)
				if requirement.FullResourceName != "//"+requirement.ResourceService+"/"+requirement.ResourceName {
					t.Fatalf("%s %s has inconsistent full resource name: %#v", stepID, permission, requirement)
				}
			}
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatalf("%s %s compensation=%t targets = %v; want %v", stepID, permission, compensation, got, want)
		}
	}

	assertTargets("k1a-audit-handoff", "storage.buckets.create", false, "project")
	assertTargets("k1a-audit-handoff", "storage.buckets.get", false, "audit-bucket")
	assertTargets("k2h-lock-adoption", "storage.objects.create", false, "control-adoption", "pending-harness")
	assertTargets("k2h-lock-adoption", "storage.objects.update", false, "environment-lock")
	assertTargets("t1-network", "compute.networks.create", false, "project")
	assertTargets("t1-network", "compute.networks.get", false, "test-network")
	assertTargets("t1-network", "compute.networks.delete", true, "test-network")
	assertTargets("t1-network", "compute.networks.list", true, "project")
	assertTargets("t5-identities", "iam.serviceAccounts.setIamPolicy", false,
		"test-destructive-sa", "test-operator-sa", "test-vm-sa")
	assertTargets("t7-nightly-wipe", "run.jobs.create", false, "project")
	assertTargets("t7-nightly-wipe", "run.jobs.get", false, "test-wipe-job")
	assertTargets("t7-nightly-wipe", "iam.serviceAccounts.actAs", false, "test-wipe-sa")
	if len(intents["bootstrap-owner-election"].CompensationPermissions) != 0 ||
		len(intents["t8-isolation-gate"].CompensationPermissions) != 0 {
		t.Fatal("non-compensating intents must seal an empty compensation matrix")
	}
}
