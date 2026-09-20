// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/app"
	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/gcp"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

var update = flag.Bool("update", false, "rewrite golden files")

var fixedNow = time.Date(2026, 9, 7, 12, 30, 0, 0, time.UTC)

const (
	fixtureAccount = "operator@example.invalid"
	fixtureProject = "example-project"
	fixtureRegion  = "us-central1"
	fixtureZone    = "us-central1-a"
)

type outcome struct {
	code   int
	stdout string
	stderr string
}

func runCLI(t *testing.T, providers Providers, now time.Time, args ...string) outcome {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := Run(args, &stdout, &stderr, Environment{
		Getenv:  func(string) string { return "" },
		HomeDir: func() (string, error) { return t.TempDir(), nil },
		Now:     func() time.Time { return now },
	}, providers)
	return outcome{code: code, stdout: stdout.String(), stderr: stderr.String()}
}

func TestVersion(t *testing.T) {
	t.Parallel()
	result := runCLI(t, Providers{}, fixedNow, "version")
	if result.code != ExitOK || !strings.Contains(result.stdout, "ctrldb "+Version) || !strings.Contains(result.stdout, LiveApplyRefusal) {
		t.Fatalf("version = %+v", result)
	}
	result = runCLI(t, Providers{}, fixedNow, "version", "--json")
	var decoded map[string]any
	if result.code != ExitOK || json.Unmarshal([]byte(result.stdout), &decoded) != nil || decoded["schema"] != "VersionV1" || decoded["liveApply"] != false {
		t.Fatalf("version --json = %+v", result)
	}
}

func TestUsageErrors(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{}, {"bogus"}, {"version", "extra"}, {"test-harness"}, {"test-harness", "bogus"}, {"test-harness", "show-plan"}, {"test-harness", "plan", "--manifest", "x"}} {
		if result := runCLI(t, Providers{}, fixedNow, args...); result.code != ExitUsage || result.stdout != "" {
			t.Fatalf("args %v = %+v, want exit 2 and no stdout", args, result)
		}
	}
}

func TestFlagDiagnosticsAreRedacted(t *testing.T) {
	t.Parallel()
	result := runCLI(t, Providers{}, fixedNow, "version", "--json=ya29.AbCdEfGhIjKlMnOpQrStUvWxYz0123456789")
	if result.code != ExitUsage || result.stdout != "" || strings.Contains(result.stderr, "ya29.") ||
		!strings.Contains(result.stderr, "[redacted-token]") {
		t.Fatalf("secret-shaped flag diagnostic = %+v", result)
	}
}

func TestApplyAlwaysRefuses(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"test-harness", "apply"},
		{"test-harness", "apply", "plan-0123456789abcdef", "--approve", "plan-0123456789abcdef"},
		{"test-harness", "apply", "--force", "--yes"},
	} {
		result := runCLI(t, Providers{}, fixedNow, args...)
		if result.code != ExitPreconditionFailed || result.stdout != "" || !strings.Contains(result.stderr, LiveApplyRefusal) {
			t.Fatalf("apply %v = %+v", args, result)
		}
	}
}

func TestPlanRequiresExplicitPriceTableBeforeObservation(t *testing.T) {
	t.Parallel()
	out := filepath.Join(t.TempDir(), "plan.json")
	observer := &fakeObserver{t: t}
	result := runCLI(t, Providers{Observer: observer}, fixedNow,
		"test-harness", "plan", "--manifest", "testdata/manifest-disposable.json", "--account", fixtureAccount, "--plan-out", out)
	if result.code != ExitPreconditionFailed || !strings.Contains(result.stderr, "--price-table is required") || result.stdout != "" {
		t.Fatalf("plan without providers = %+v", result)
	}
	if observer.calls != 0 {
		t.Fatalf("read-only observation ran before the evidence gate")
	}
	if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("plan output written despite refusal: %v", err)
	}
}

func TestPlanRejectsInvalidOrOversizedPriceTableBeforeObservation(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name string
		data []byte
		text string
	}{
		{name: "invalid", data: []byte(`{}`), text: "price table rejected"},
		{name: "oversized", data: make([]byte, maximumPriceTableBytes+1), text: "exceeds the 8 MiB limit"},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			table := filepath.Join(directory, "prices.json")
			if err := os.WriteFile(table, test.data, 0o600); err != nil {
				t.Fatal(err)
			}
			observer := &fakeObserver{t: t}
			result := runCLI(t, Providers{Observer: observer, Permissions: fakeProviders{t: t}}, fixedNow,
				"test-harness", "plan", "--manifest", "testdata/manifest-disposable.json", "--account", fixtureAccount,
				"--price-table", table, "--plan-out", filepath.Join(directory, "plan.json"))
			if result.code != ExitPreconditionFailed || !strings.Contains(result.stderr, test.text) || observer.calls != 0 {
				t.Fatalf("result = %+v, observations = %d", result, observer.calls)
			}
		})
	}
}

func TestPlanUsesExplicitPriceTableWithInjectedReadOnlyDependencies(t *testing.T) {
	t.Parallel()
	out := filepath.Join(t.TempDir(), "plan.json")
	providers := Providers{Observer: &fakeObserver{t: t}, Permissions: fakeProviders{t: t}}
	result := runCLI(t, providers, fixedNow,
		"test-harness", "plan", "--manifest", "testdata/manifest-disposable.json", "--account", fixtureAccount,
		"--price-table", "testdata/price-table-v2.json", "--plan-out", out)
	if result.code != ExitOK {
		t.Fatalf("plan = %+v", result)
	}
	encoded, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := bootstrap.ParseCompiledPlan(encoded)
	if err != nil || plan.Pricing().Schema != bootstrap.PricingSchemaV3 || plan.Pricing().PriceTableDate != "2026-09-01" {
		t.Fatalf("compiled pricing = %#v, err = %v", plan.Pricing(), err)
	}
}

func TestPlanRequiresAbsoluteGcloudForDefaultPermissionProofBeforeObservation(t *testing.T) {
	t.Parallel()
	observer := &fakeObserver{t: t}
	result := runCLI(t, Providers{Observer: observer}, fixedNow,
		"test-harness", "plan", "--manifest", "testdata/manifest-disposable.json", "--account", fixtureAccount,
		"--gcloud", "gcloud", "--price-table", "testdata/price-table-v2.json", "--plan-out", filepath.Join(t.TempDir(), "plan.json"))
	if result.code != ExitPreconditionFailed || !strings.Contains(result.stderr, "absolute path") || observer.calls != 0 {
		t.Fatalf("result = %+v, observations = %d", result, observer.calls)
	}
}

func TestPlanRejectsInvalidManifestBeforeAnyObservation(t *testing.T) {
	t.Parallel()
	observer := &fakeObserver{t: t}
	providers := Providers{Observer: observer, Pricing: fakeProviders{t: t}, Permissions: fakeProviders{t: t}}
	result := runCLI(t, providers, fixedNow,
		"test-harness", "plan", "--manifest", "../config/testdata/manifest-v1alpha1.yaml", "--account", fixtureAccount, "--plan-out", filepath.Join(t.TempDir(), "p.json"))
	if result.code != ExitPreconditionFailed || observer.calls != 0 {
		t.Fatalf("non-disposable manifest = %+v, observations %d", result, observer.calls)
	}
	result = runCLI(t, providers, fixedNow,
		"test-harness", "plan", "--manifest", filepath.Join(t.TempDir(), "missing.json"), "--account", fixtureAccount, "--plan-out", filepath.Join(t.TempDir(), "p.json"))
	if result.code != ExitError || observer.calls != 0 {
		t.Fatalf("missing manifest = %+v", result)
	}
}

func TestPlanCompilesThroughInjectedEvidenceAndWritesExclusively(t *testing.T) {
	t.Parallel()
	out := filepath.Join(t.TempDir(), "plan-ya29.AbCdEfGhIjKlMnOpQrStUvWxYz0123456789.json")
	providers := Providers{Observer: &fakeObserver{t: t}, Pricing: fakeProviders{t: t}, Permissions: fakeProviders{t: t}}
	result := runCLI(t, providers, fixedNow,
		"test-harness", "plan", "--manifest", "testdata/manifest-disposable.json", "--account", fixtureAccount, "--plan-out", out)
	if result.code != ExitOK || !strings.Contains(result.stdout, "plan plan-") {
		t.Fatalf("plan = %+v", result)
	}
	info, err := os.Stat(out)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("plan output mode/err = %v, %v", info, err)
	}
	encoded, _ := os.ReadFile(out)
	plan, err := bootstrap.ParseCompiledPlan(encoded)
	if err != nil || plan.Plan().ProjectID != fixtureProject || plan.Plan().Principal != fixtureAccount {
		t.Fatalf("written plan invalid: %v", err)
	}
	if result := runCLI(t, providers, fixedNow,
		"test-harness", "plan", "--manifest", "testdata/manifest-disposable.json", "--account", fixtureAccount, "--plan-out", out); result.code != ExitPreconditionFailed {
		t.Fatalf("overwrite accepted: %+v", result)
	}
	if strings.Contains(result.stdout+result.stderr, "ya29.") {
		t.Fatalf("output leaked a token shape")
	}
}

func TestPlanPreflightFailureIsNotReportedAsResumable(t *testing.T) {
	t.Parallel()
	out := filepath.Join(t.TempDir(), "plan.json")
	providers := Providers{
		Observer: &fakeObserver{t: t, err: errors.New("provider unavailable")},
		Pricing:  fakeProviders{t: t}, Permissions: fakeProviders{t: t},
	}
	result := runCLI(t, providers, fixedNow,
		"test-harness", "plan", "--manifest", "testdata/manifest-disposable.json", "--account", fixtureAccount, "--plan-out", out)
	if result.code != ExitError || result.stdout != "" || strings.Contains(result.stderr, "resumable") {
		t.Fatalf("preflight failure = %+v", result)
	}
	if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("plan output written after preflight failure: %v", err)
	}
}

func TestPlanRevalidatesClockAndEvidenceBeforeWriting(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name  string
		times []time.Time
		code  int
		text  string
	}{
		{name: "clock regression", times: []time.Time{fixedNow, fixedNow.Add(-time.Second)}, code: ExitPreconditionFailed, text: "moved backward"},
		{name: "evidence expires before write", times: []time.Time{fixedNow, fixedNow, fixedNow.Add(5 * time.Minute)}, code: ExitStalePlan, text: "expired"},
	} {
		t.Run(test.name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "plan.json")
			index := 0
			environment := Environment{
				Getenv: func(string) string { return "" }, HomeDir: func() (string, error) { return t.TempDir(), nil },
				Now: func() time.Time {
					if index >= len(test.times) {
						return test.times[len(test.times)-1]
					}
					value := test.times[index]
					index++
					return value
				},
			}
			var stdout, stderr bytes.Buffer
			providers := Providers{Observer: &fakeObserver{t: t}, Pricing: fakeProviders{t: t}, Permissions: fakeProviders{t: t}}
			code := Run([]string{"test-harness", "plan", "--manifest", "testdata/manifest-disposable.json", "--account", fixtureAccount, "--plan-out", out}, &stdout, &stderr, environment, providers)
			if code != test.code || stdout.Len() != 0 || !strings.Contains(stderr.String(), test.text) {
				t.Fatalf("plan result = code %d stdout %q stderr %q", code, stdout.String(), stderr.String())
			}
			if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("plan output written after temporal failure: %v", err)
			}
		})
	}
}

func TestShowPlanGoldenOutputs(t *testing.T) {
	if *update {
		encoded, err := fixtureCompiledPlan(t).CanonicalJSON()
		if err != nil {
			t.Fatalf("encode fixture plan: %v", err)
		}
		if err := os.WriteFile("testdata/wf-test-plan.json", encoded, 0o644); err != nil {
			t.Fatalf("write fixture plan: %v", err)
		}
	}
	human := runCLI(t, Providers{}, fixedNow, "test-harness", "show-plan", "testdata/wf-test-plan.json")
	if human.code != ExitOK || human.stderr != "" {
		t.Fatalf("show-plan = %+v", human)
	}
	compareGolden(t, "testdata/show-plan.golden.txt", human.stdout)
	asJSON := runCLI(t, Providers{}, fixedNow, "test-harness", "show-plan", "--json", "testdata/wf-test-plan.json")
	if asJSON.code != ExitOK {
		t.Fatalf("show-plan --json = %+v", asJSON)
	}
	var packet Packet
	if err := json.Unmarshal([]byte(asJSON.stdout), &packet); err != nil || packet.Schema != PacketSchemaV5 || packet.ApprovalReady ||
		len(packet.Blockers) != 2 || packet.Hashes.EnvelopeHash != "" || len(packet.Resources) != 24 || len(packet.Steps) != 18 ||
		len(packet.IAMIdentities.Roles) != 5 || len(packet.IAMIdentities.ProjectBindings) != 12 ||
		len(packet.IAMIdentities.SubnetBindings) != 1 || len(packet.IAMIdentities.ServiceAccountBindings) != 5 ||
		packet.Cost.PriceTableRevision != strings.Repeat("b", 64) || len(packet.Cost.PriceTableRegions) != 1 ||
		len(packet.Cost.Sources) != 1 || packet.Cost.Sources[0].ID != "fixture" {
		t.Fatalf("packet decode = %v (%d resources, %d steps)", err, len(packet.Resources), len(packet.Steps))
	}
	compareGolden(t, "testdata/show-plan.golden.json", asJSON.stdout)
	for _, forbidden := range []string{"asia-south1", "10.20.0.0/24", "ya29.", "BEGIN PRIVATE KEY"} {
		if strings.Contains(human.stdout+asJSON.stdout, forbidden) {
			t.Fatalf("packet contains %q", forbidden)
		}
	}
}

func TestShowPlanRejectsTamperedOrExpiredInput(t *testing.T) {
	t.Parallel()
	encoded, err := os.ReadFile("testdata/wf-test-plan.json")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	tampered := filepath.Join(t.TempDir(), "tampered.json")
	if err := os.WriteFile(tampered, bytes.Replace(encoded, []byte("ctrldb-test-vpc"), []byte("ctrldb-prod-vpc"), 1), 0o600); err != nil {
		t.Fatalf("write tampered: %v", err)
	}
	if result := runCLI(t, Providers{}, fixedNow, "test-harness", "show-plan", tampered); result.code != ExitStalePlan || result.stdout != "" {
		t.Fatalf("tampered plan = %+v", result)
	}
	expired := runCLI(t, Providers{}, fixedNow.Add(24*time.Hour), "test-harness", "show-plan", "testdata/wf-test-plan.json")
	if expired.code != ExitOK || !strings.Contains(expired.stdout, "EXPIRED") {
		t.Fatalf("expired plan review = %+v", expired)
	}
}

func TestShowPlanRejectsUnavailableTrustedClock(t *testing.T) {
	t.Parallel()
	result := runCLI(t, Providers{}, time.Time{}, "test-harness", "show-plan", "testdata/wf-test-plan.json")
	if result.code != ExitPreconditionFailed || result.stdout != "" || !strings.Contains(result.stderr, "zero time") {
		t.Fatalf("show-plan with zero clock = %+v", result)
	}
}

func TestRenderRedactsSecretShapes(t *testing.T) {
	t.Parallel()
	packet := Packet{Schema: PacketSchemaV5, Plan: PacketPlan{PlanID: "plan-0123456789abcdef", Account: "token=ya29.AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"}}
	packet.Recovery.Risks = []string{"-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----", "password: hunter2"}
	rendered := strings.Join(RenderPacket(packet), "\n")
	for _, secret := range []string{"ya29.", "MIIB", "hunter2"} {
		if strings.Contains(rendered, secret) {
			t.Fatalf("rendered packet leaked %q:\n%s", secret, rendered)
		}
	}
	raw, _ := json.Marshal(packet)
	var stdout, stderr bytes.Buffer
	run := &invocation{stdout: &stdout, stderr: &stderr}
	if run.emitJSON(packet) != ExitOK || strings.Contains(stdout.String(), "hunter2") || strings.Contains(stdout.String(), "ya29.") || !bytes.Contains(raw, []byte("hunter2")) {
		t.Fatalf("json packet leaked secrets: %s", stdout.String())
	}
}

func TestExitCodeMapping(t *testing.T) {
	t.Parallel()
	cases := map[error]int{
		nil: ExitOK, app.ErrLockHeld: ExitLockHeld, app.ErrPlanExpired: ExitStalePlan, app.ErrDrift: ExitStalePlan,
		app.ErrApprovalInvalid: ExitApprovalRequired, app.ErrOperationPaused: ExitPartial, app.ErrOperationFailed: ExitVerificationFailed,
		app.ErrAuthorizationDenied: ExitPreconditionFailed, errors.New("other"): ExitError,
	}
	for err, want := range cases {
		if got := ExitCodeFor(err); got != want {
			t.Fatalf("ExitCodeFor(%v) = %d, want %d", err, got, want)
		}
	}
}

func compareGolden(t *testing.T, path, actual string) {
	t.Helper()
	if *update {
		if err := os.WriteFile(path, []byte(actual), 0o644); err != nil {
			t.Fatalf("write golden: %v", err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s: %v (run with -update to create)", path, err)
	}
	if string(want) != actual {
		t.Fatalf("%s differs from golden:\n%s", path, actual)
	}
}

// fakeObserver returns the fixture preflight re-timed to the CLI clock. It
// never constructs a process boundary.
type fakeObserver struct {
	t     *testing.T
	calls int
	err   error
}

func (observer *fakeObserver) ObserveHarness(_ context.Context, request gcp.HarnessReadRequest) (observation.HarnessPreflight, error) {
	observer.calls++
	if observer.err != nil {
		return observation.HarnessPreflight{}, observer.err
	}
	if request.Account != fixtureAccount || request.Configuration.Project() != fixtureProject {
		observer.t.Fatalf("observer received an unexpected request: %+v", request.Account)
	}
	provider := func(parts ...string) string {
		return strings.Join(append([]string{"projects", fixtureProject}, parts...), "/")
	}
	services := make([]observation.APIService, 0)
	for _, name := range request.RequiredAPIs {
		services = append(services, observation.APIService{Name: name, State: observation.APIEnabled})
	}
	seed := observation.Seed{
		Account: fixtureAccount, Project: fixtureProject, Region: fixtureRegion, Zone: fixtureZone,
		GcloudVersion: observation.SupportedGcloudVersion, CompletenessPolicy: observation.GcloudCompletenessPolicy,
		ObservedAt: fixedNow.Add(-time.Minute), ValidUntil: fixedNow.Add(4 * time.Minute), Schemas: observation.RequiredSchemas(),
		Regions: []observation.Region{{Name: fixtureRegion, Availability: observation.AvailabilityUp, ProviderID: provider("regions", fixtureRegion)}},
		Zones:   []observation.Zone{{Name: fixtureZone, Region: fixtureRegion, Availability: observation.AvailabilityUp, ProviderID: provider("zones", fixtureZone)}},
		MachineTypes: []observation.MachineType{{Name: "e2-medium", Zone: fixtureZone, GuestCPUs: 2, MemoryMiB: 4096,
			ProviderID: provider("zones", fixtureZone, "machineTypes", "e2-medium")}},
		APIs: services, Exhaustive: true,
	}
	preflight, err := observation.NewHarnessPreflight(seed)
	if err != nil {
		observer.t.Fatalf("NewHarnessPreflight() unexpected error: %v", err)
	}
	return preflight, nil
}

// fakeProviders re-time the saved fixture plan's evidence to the CLI clock.
type fakeProviders struct{ t *testing.T }

func (providers fakeProviders) savedPlan() bootstrap.CompiledPlan {
	return fixtureCompiledPlan(providers.t)
}

func fixtureCompiledPlan(t *testing.T, initial ...bool) bootstrap.CompiledPlan {
	t.Helper()
	manifest, err := os.ReadFile("testdata/manifest-disposable.json")
	if err != nil {
		t.Fatalf("read fixture manifest: %v", err)
	}
	document, err := config.DecodeManifest(manifest)
	if err != nil {
		t.Fatalf("decode fixture manifest: %v", err)
	}
	configuration, err := config.HarnessConfigurationFromManifest(document)
	if err != nil {
		t.Fatalf("project fixture manifest: %v", err)
	}
	preflight, err := (&fakeObserver{t: t}).ObserveHarness(context.Background(), gcp.HarnessReadRequest{
		Account: fixtureAccount, Configuration: configuration, RequiredAPIs: bootstrap.RequiredAPIs(),
	})
	if err != nil {
		t.Fatalf("build fixture preflight: %v", err)
	}
	estimate := func(amount int64, basis string) bootstrap.PricingComponentEstimate {
		return bootstrap.PricingComponentEstimate{AmountMicros: amount, SourceIDs: []string{"fixture"}, Basis: basis}
	}
	pricing := bootstrap.PricingEvidence{
		MachineType: "e2-medium", Region: fixtureRegion, Zone: fixtureZone, GuestCPUs: 2, MemoryMiB: 4096,
		DiskGiB: 100, Instances: 3, LifetimeSeconds: int64((8 * time.Hour) / time.Second),
		Components: bootstrap.PricingComponents{
			Compute: estimate(1_000_000, "maximum compute"), Disks: estimate(1_000_000, "maximum disks"),
			CloudNAT: estimate(500_000, "bounded NAT"), Scheduler: estimate(500_000, "bounded scheduler"),
			Run: estimate(500_000, "bounded Run"), Storage: estimate(500_000, "bounded storage"),
			Logging: estimate(500_000, "bounded logging"), TransientVerification: estimate(500_000, "bounded transient verification"),
		},
		EstimatedRunMicros: 5_000_000, Currency: "USD", PriceTableDate: "2026-09-07",
		PriceTableRevision: strings.Repeat("b", 64), PriceTableRegions: []string{fixtureRegion},
		Sources: []bootstrap.PricingSource{{ID: "fixture", URL: "https://cloud.google.com/fixture-pricing", RetrievedAt: "2026-09-07", Selection: "fictional test pricing"}},
		Schema:  bootstrap.PricingSchemaV3, ObservedAt: fixedNow.Add(-time.Minute), ValidUntil: fixedNow.Add(4 * time.Minute),
	}
	pricing.Revision = revision(t, pricing)
	grants, err := bootstrap.ExpectedPermissionGrants(configuration, fixtureAccount)
	if err != nil {
		t.Fatalf("build fixture grants: %v", err)
	}
	permissions := bootstrap.PermissionEvidence{
		Account: fixtureAccount, Project: fixtureProject, Schema: bootstrap.PermissionEvidenceSchemaV2,
		ObservedAt: fixedNow.Add(-time.Minute), ValidUntil: fixedNow.Add(4 * time.Minute), Grants: grants,
	}
	if len(initial) > 1 {
		t.Fatal("at most one permission mode")
	}
	if len(initial) == 1 && initial[0] {
		permissions.Schema = bootstrap.PermissionEvidenceSchemaV3
		permissions.Grants, permissions.Deferred, err = bootstrap.InitialPermissionCatalogue(configuration, fixtureAccount)
		if err != nil {
			t.Fatal(err)
		}
	}
	permissions.Revision = revision(t, permissions)
	snapshot, err := config.BuildPolicySnapshot(document)
	if err != nil {
		t.Fatalf("build fixture policy snapshot: %v", err)
	}
	plan, err := bootstrap.Compile(bootstrap.CompileRequest{
		Configuration: configuration, Preflight: preflight, PlanID: "plan-0123456789abcdef",
		CreatedAt: fixedNow, ExpiresAt: fixedNow.Add(time.Hour), LocalPolicyHash: snapshot.SHA256(), ApprovedPolicyHash: snapshot.SHA256(),
		Pricing: pricing, Permissions: permissions,
	})
	if err != nil {
		t.Fatalf("compile fixture plan: %v", err)
	}
	return plan
}

func (providers fakeProviders) Price(_ context.Context, request PricingRequest) (bootstrap.PricingEvidence, error) {
	if request.Configuration.Project() != fixtureProject || request.Configuration.Region() != fixtureRegion ||
		request.Configuration.Zone() != fixtureZone {
		providers.t.Fatalf("pricing provider received an incomplete configuration")
	}
	evidence := providers.savedPlan().Pricing()
	evidence.ObservedAt, evidence.ValidUntil, evidence.Revision = request.Now.Add(-time.Minute), request.Now.Add(4*time.Minute), ""
	evidence.Revision = revision(providers.t, evidence)
	return evidence, nil
}

func (providers fakeProviders) Prove(_ context.Context, request PermissionRequest) (bootstrap.PermissionEvidence, error) {
	if request.Configuration.Project() != fixtureProject || request.Configuration.Region() != fixtureRegion ||
		request.Configuration.Zone() != fixtureZone {
		providers.t.Fatalf("permission provider received an incomplete configuration")
	}
	evidence := providers.savedPlan().PermissionEvidence()
	evidence.ObservedAt, evidence.ValidUntil, evidence.Revision = request.Now.Add(-time.Minute), request.Now.Add(4*time.Minute), ""
	evidence.Revision = revision(providers.t, evidence)
	return evidence, nil
}

func revision(t *testing.T, value any) string {
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:])
}
