// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

func TestMain(m *testing.M) {
	processHelper := false
	for _, argument := range os.Args[1:] {
		if strings.HasPrefix(argument, "-test.") {
			processHelper = true
			break
		}
	}
	if filepath.Base(os.Args[0]) == "gcloud" && len(os.Args) > 1 && !processHelper {
		if len(os.Args) > 2 && os.Args[1] == "compute" && os.Args[2] == "start-iap-tunnel" {
			runIAPStreamHelper()
			os.Exit(0)
		}
		runReadHelper()
		os.Exit(0)
	}
	// Stalled fixtures run until the per-call limit; keep the 30 s the
	// fixtures were written against instead of the 120 s production value.
	sdkCallTimeout = 30 * time.Second
	// Fixture refusals and failed reads are final; keep their bounded
	// re-reads short.
	identitySettleDelay = 20 * time.Millisecond
	acquisitionAccessRetryDelay = 20 * time.Millisecond
	os.Exit(m.Run())
}

func TestReadClientObservesCompleteDeterministicHarnessPreflight(t *testing.T) {
	client, _ := testReadClient(t, "valid", 5*time.Second)
	emulation := client.googleIdentity.base.(*gcloudEmulation)
	request := validHarnessReadRequest(t)
	first, err := client.ObserveHarness(context.Background(), request)
	if err != nil {
		t.Fatalf("ObserveHarness() error = %v", err)
	}
	second, err := client.ObserveHarness(context.Background(), request)
	if err != nil {
		t.Fatalf("second ObserveHarness() error = %v", err)
	}

	if !first.Exhaustive() || first.Account() != request.Account || first.Project() != request.Configuration.Project() ||
		first.Region() != request.Configuration.Region() || first.Zone() != request.Configuration.Zone() ||
		first.GcloudVersion() != observation.SupportedGcloudVersion {
		t.Fatalf("preflight context = %#v", first)
	}
	if first.CompletenessPolicy() != observation.GcloudCompletenessPolicy {
		t.Fatalf("completeness policy = %q", first.CompletenessPolicy())
	}
	if first.Revision() != second.Revision() {
		t.Fatalf("deterministic revision changed: %s != %s", first.Revision(), second.Revision())
	}
	if got := first.APIState("compute.googleapis.com"); got != observation.APIEnabled {
		t.Fatalf("compute API = %q", got)
	}
	if got := first.APIState("iam.googleapis.com"); got != observation.APIDisabled {
		t.Fatalf("IAM API = %q", got)
	}
	if got := first.APIState("unrequested.googleapis.com"); got != observation.APIUnknown {
		t.Fatalf("unrequested API = %q", got)
	}
	if got, ingressErr := first.PublicMongoDBIngressAt(first.ObservedAt()); ingressErr != nil || !slices.Equal(got, []string{"public-mongodb"}) {
		t.Fatalf("public MongoDB rules = %v", got)
	}
	serviceAccountFound := false
	for _, resource := range first.Resources() {
		if resource.Kind == observation.ResourceServiceAccount && resource.ImmutableID == "123456789012345678901" {
			serviceAccountFound = true
		}
	}
	if !serviceAccountFound {
		t.Fatal("service-account immutable identity was not preserved")
	}
	collisions := map[observation.ResourceKind]string{
		observation.ResourceNetwork:        "ctrldb-test-vpc",
		observation.ResourceSubnetwork:     "ctrldb-test-subnet",
		observation.ResourceRouter:         "ctrldb-test-router",
		observation.ResourceNAT:            "ctrldb-test-nat",
		observation.ResourceFirewall:       "ctrldb-test-iap-ssh",
		observation.ResourceInstance:       "ctrldb-test-run-node",
		observation.ResourceDisk:           "ctrldb-test-run-data",
		observation.ResourceSnapshot:       "ctrldb-test-run-snapshot",
		observation.ResourceAddress:        "ctrldb-test-run-address",
		observation.ResourceResourcePolicy: "ctrldb-test-run-policy",
		observation.ResourceServiceAccount: "ctrldb-test-operator@example-project.iam.gserviceaccount.com",
		observation.ResourceCustomRole:     "ctrldbTestOperator",
		observation.ResourceBucket:         "example-project-ctrldb-state",
		observation.ResourceSecret:         "ctrldb-test-run-secret",
		observation.ResourceRunJob:         "ctrldb-test-wipe",
		observation.ResourceSchedulerJob:   "ctrldb-test-wipe-schedule",
	}
	for kind, name := range collisions {
		if !first.HasCollision(kind, name) {
			t.Errorf("missing %s collision for %q", kind, name)
		}
	}
	overlap, err := first.CIDROverlapsAt(request.Configuration.CIDR(), first.ObservedAt())
	if err != nil || !overlap {
		t.Fatalf("CIDROverlaps() = %v, %v", overlap, err)
	}

	// Every provider request is a read through the official clients, and the
	// field masks keep the nested arrays the parser needs to detect public
	// ingress, NAT collisions and secondary-range overlap.
	masks := ""
	for _, sent := range emulation.sent() {
		if sent.Method != http.MethodGet {
			t.Fatalf("harness preflight sent %s %s", sent.Method, sent.URL.Path)
		}
		masks += sent.URL.Query().Get("fields") + "\n"
	}
	for _, field := range []string{"secondaryIpRanges(ipCidrRange)", "nats(name)", "allowed(IPProtocol,ports)"} {
		if !strings.Contains(masks, field) {
			t.Fatalf("inventory projection omits array traversal for %s", field)
		}
	}
	for cidr, want := range map[string]bool{"10.41.0.0/24": true, "10.42.0.0/24": false} {
		got, err := first.CIDROverlapsAt(cidr, first.ObservedAt())
		if err != nil || got != want {
			t.Fatalf("secondary CIDR overlap %s = %v, %v; want %v", cidr, got, err, want)
		}
	}
}

func TestReadIdentityAcceptsOnlyVerifiedSDKReleases(t *testing.T) {
	for _, version := range []string{"565.0.0", "586.0.0"} {
		t.Run(version, func(t *testing.T) {
			client, _ := testReadClient(t, "supported-version-"+version, 30*time.Second)
			_, actual, err := client.readIdentity(context.Background(), commandContext{account: "operator@example.invalid", project: "example-project"})
			if err != nil || actual != version {
				t.Fatalf("SDK %s identity read failed: %v, %s", version, err, actual)
			}
		})
	}
}

func TestLatestStableSDKCompletesHarnessPreflight(t *testing.T) {
	const version = "586.0.0"
	client, _ := testReadClient(t, "supported-version-"+version, 5*time.Second)
	preflight, err := client.ObserveHarness(context.Background(), validHarnessReadRequest(t))
	if err != nil {
		t.Fatalf("Cloud SDK %s harness preflight: %v", version, err)
	}
	if !preflight.Exhaustive() || preflight.GcloudVersion() != version || !preflight.FreshAt(fixedClock()) {
		t.Fatalf("Cloud SDK %s returned incomplete or incorrectly versioned preflight", version)
	}
}

func TestReadClientRejectsInvalidContextAndOptions(t *testing.T) {
	configuration := validHarnessConfiguration(t)
	client, _ := testReadClient(t, "valid", 5*time.Second)
	tests := []HarnessReadRequest{
		{Account: "", Configuration: configuration, RequiredAPIs: []string{"compute.googleapis.com"}},
		{Account: "not-an-account", Configuration: configuration, RequiredAPIs: []string{"compute.googleapis.com"}},
		{Account: "operator@example.invalid", Configuration: configuration},
		{Account: "operator@example.invalid", Configuration: configuration, RequiredAPIs: []string{"bad service"}},
		{Account: "operator@example.invalid", Configuration: configuration, RequiredAPIs: []string{"compute.googleapis.com", "compute.googleapis.com"}},
	}
	for index, request := range tests {
		_, err := client.ObserveHarness(context.Background(), request)
		assertReadFailure(t, fmt.Sprintf("request-%d", index), err, ReadFailureInvalid)
	}

	executable := readHelperExecutable(t)
	base := ReadClientOptions{GcloudPath: executable, SearchPath: "/usr/bin:/bin", Home: t.TempDir(), CloudSDKConfig: t.TempDir(), Locale: "C.UTF-8", CommandTimeout: time.Second, EvidenceTTL: time.Minute, Clock: fixedClock}
	invalid := []func(*ReadClientOptions){
		func(value *ReadClientOptions) { value.CommandTimeout = 0 },
		func(value *ReadClientOptions) { value.CommandTimeout = readTimeout + time.Second },
		func(value *ReadClientOptions) { value.EvidenceTTL = 0 },
		func(value *ReadClientOptions) { value.EvidenceTTL = observation.MaxEvidenceLifetime + time.Second },
		func(value *ReadClientOptions) { value.Locale = "" },
		func(value *ReadClientOptions) { value.Clock = nil },
	}
	for index, mutate := range invalid {
		options := base
		mutate(&options)
		_, err := NewReadClient(options)
		assertReadFailure(t, fmt.Sprintf("options-%d", index), err, ReadFailureInvalid)
	}
}

func TestReadClientFailsClosedOnHostileProviderOutput(t *testing.T) {
	// The SDK release comes only from local `gcloud info` discovery; an
	// unsupported, failing or oversized discovery refuses the read as a failure
	// of that process, before any provider request. Identity evidence comes
	// from the official clients: a foreign principal refuses the identity
	// snapshot (the snapshot reports its failures as process failures of
	// SDKIdentitySnapshotV1) before any inventory read. Inventory responses are
	// parsed strictly. (gcloud configuration, stderr diagnostics and page exit
	// codes are no longer inputs; the official-client equivalents are covered
	// by TestGoogleIdentityRejectsAmbiguousCredentialsBeforeNetwork,
	// TestGoogleRegionsRejectIncompleteOrAmbiguousLists and the instance
	// inventory partial-success cases.)
	tests := []struct {
		scenario string
		kind     ReadFailureKind
		source   string
	}{
		{scenario: "unsupported-version", kind: ReadFailureProcess, source: "sdk runtime"},
		{scenario: "malformed", kind: ReadFailureSchema},
		{scenario: "trailing", kind: ReadFailureSchema},
		{scenario: "duplicate-field", kind: ReadFailureSchema},
		{scenario: "unknown-field", kind: ReadFailureSchema},
		{scenario: "duplicate-identity", kind: ReadFailureSchema},
		{scenario: "cross-project", kind: ReadFailureSchema},
		{scenario: "cross-account", kind: ReadFailureProcess, source: schemaIdentity},
		{scenario: "cross-location", kind: ReadFailureSchema},
		{scenario: "cross-location-project", kind: ReadFailureSchema},
		{scenario: "unknown-api-state", kind: ReadFailureSchema},
		{scenario: "malformed-api-name", kind: ReadFailureSchema},
		{scenario: "oversized", kind: ReadFailureProcess, source: "sdk runtime"},
		{scenario: "nonzero-secret", kind: ReadFailureProcess, source: "sdk runtime"},
	}
	for _, test := range tests {
		t.Run(test.scenario, func(t *testing.T) {
			// The race detector substantially increases process-helper startup
			// time on loaded builders. Keep this well below the production bound,
			// but do not let fixture scheduling mask the intended parser failure.
			client, _ := testReadClient(t, test.scenario, 30*time.Second)
			emulation := client.googleIdentity.base.(*gcloudEmulation)
			_, err := client.ObserveHarness(context.Background(), validHarnessReadRequest(t))
			assertReadFailure(t, test.scenario, err, test.kind)
			if err != nil && strings.Contains(err.Error(), "SYNTHETIC_SECRET_VALUE") {
				t.Fatal("provider error exposed stderr")
			}
			if test.source == "" {
				return
			}
			var failure *ReadError
			if !errors.As(err, &failure) || failure.source != test.source {
				t.Fatalf("%s refused at %#v, want %q", test.scenario, err, test.source)
			}
			for _, sent := range emulation.sent() {
				if sent.URL.Host != "www.googleapis.com" && !(sent.URL.Host == "cloudresourcemanager.googleapis.com" && sent.URL.Path == "/v1/projects/example-project") {
					t.Fatalf("%s reached inventory: %s %s", test.scenario, sent.URL.Host, sent.URL.Path)
				}
			}
		})
	}
}

func TestReadClientPropagatesTimeoutAndCancellationAsSanitizedProcessFailures(t *testing.T) {
	client, _ := testReadClient(t, "timeout", 20*time.Millisecond)
	_, err := client.ObserveHarness(context.Background(), validHarnessReadRequest(t))
	assertReadFailure(t, "timeout", err, ReadFailureProcess)

	client, _ = testReadClient(t, "valid", time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = client.ObserveHarness(ctx, validHarnessReadRequest(t))
	assertReadFailure(t, "cancel", err, ReadFailureProcess)
}

func TestStrictJSONRejectsTopLevelAndNestedAmbiguity(t *testing.T) {
	var target []regionWire
	invalid := [][]byte{
		[]byte(``), []byte(`null`), []byte(`[] {}`), []byte(`[ {"name":"a","name":"b"} ]`),
		[]byte(`[ {"name":"a","Name":"b"} ]`),
		[]byte(`[ {"name":"a","nested":{"x":1,"x":2}} ]`),
		[]byte(`[ {"name":"a","unknown":true} ]`),
		{'[', '{', '"', 'n', 'a', 'm', 'e', '"', ':', '"', 0xff, '"', '}', ']'},
	}
	for index, input := range invalid {
		if err := decodeStrictJSON(input, &target); !errors.Is(err, errInvalidJSON) {
			t.Fatalf("input %d error = %v", index, err)
		}
	}
}

func testReadClient(t *testing.T, scenario string, timeout time.Duration) (*ReadClient, string) {
	t.Helper()
	executable := readHelperExecutable(t)
	sdkConfig := filepath.Join(t.TempDir(), scenario)
	if err := os.MkdirAll(sdkConfig, 0o700); err != nil {
		t.Fatalf("create SDK config fixture: %v", err)
	}
	client, err := NewReadClient(ReadClientOptions{
		GoogleCredentialsFile: filepath.Join(sdkConfig, "application_default_credentials.json"),
		GcloudPath:            executable, SearchPath: "/usr/bin:/bin", Home: t.TempDir(), CloudSDKConfig: sdkConfig,
		Locale: "C.UTF-8", CommandTimeout: timeout, EvidenceTTL: time.Minute, Clock: fixedClock,
	})
	if err != nil {
		t.Fatalf("NewReadClient() error = %v", err)
	}
	// Production always selects explicit ADC; serve its official API requests
	// from this fixture gcloud config.
	attachGcloudEmulation(t, client, sdkConfig)
	return client, sdkConfig
}

func readHelperExecutable(t *testing.T) string {
	t.Helper()
	current, err := os.Executable()
	if err != nil {
		t.Fatalf("resolve test executable: %v", err)
	}
	directory := t.TempDir()
	instrumented := filepath.Join(directory, "instrumented")
	if err := os.Mkdir(instrumented, 0o700); err != nil {
		t.Fatalf("create helper directory: %v", err)
	}
	if err := os.Link(current, filepath.Join(instrumented, "gcloud")); err != nil {
		t.Fatalf("create gcloud helper: %v", err)
	}
	// Each synchronous SDK fixture would otherwise spend one second in the
	// race runtime's default exit delay. Keep instrumentation/reporting on;
	// remove only that delay in the fixture subprocess, not the test runner.
	// The wrapper is constant and forwards argv verbatim through exec.
	const wrapper = "#!/bin/sh\nGORACE=atexit_sleep_ms=0\nexport GORACE\nexec \"${0%/*}/instrumented/gcloud\" \"$@\"\n"
	executable := filepath.Join(directory, "gcloud")
	if err := os.WriteFile(executable, []byte(wrapper), 0o700); err != nil {
		t.Fatalf("write gcloud fixture launcher: %v", err)
	}
	return executable
}

func validHarnessReadRequest(t *testing.T) HarnessReadRequest {
	t.Helper()
	return HarnessReadRequest{Account: "operator@example.invalid", Configuration: validHarnessConfiguration(t), RequiredAPIs: []string{"iam.googleapis.com", "compute.googleapis.com"}}
}

func validHarnessConfiguration(t *testing.T, prefixes ...string) config.HarnessConfiguration {
	t.Helper()
	fixture, err := os.ReadFile("../config/testdata/manifest-v1alpha1.yaml")
	if err != nil {
		t.Fatalf("read manifest fixture: %v", err)
	}
	manifest := strings.Replace(string(fixture), "  name: staging\n  class: staging", "  name: disposable-test\n  class: disposable", 1)
	manifest = strings.Replace(manifest, "    serviceAccount: ctrldb-host@example-project.iam.gserviceaccount.com", "    serviceAccount: ctrldb-test-vm@example-project.iam.gserviceaccount.com", 1)
	manifest = strings.Replace(manifest, "    schedulerJob: ctrldb-reconcile\n    runJob: ctrldb-reconcile\n    serviceAccount: ctrldb-reconciler@example-project.iam.gserviceaccount.com", "    schedulerJob: ctrldb-test-wipe-schedule\n    runJob: ctrldb-test-wipe\n    serviceAccount: ctrldb-test-wipe@example-project.iam.gserviceaccount.com", 1)
	testIsolation := strings.Join([]string{
		"  testIsolation:",
		"    namePrefix: ctrldb-test-",
		"    labels: {managed-by: ctrldb, environment: disposable, purpose: test}",
		"    operatorServiceAccount: ctrldb-test-operator@example-project.iam.gserviceaccount.com",
		"    destructiveServiceAccount: ctrldb-test-destructive@example-project.iam.gserviceaccount.com",
		"    network: {vpc: ctrldb-test-vpc, subnet: ctrldb-test-subnet, cidr: 10.40.0.0/24, nat: ctrldb-test-nat}",
		"    ciPrincipal: principalSet://iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/example-pool/attribute.repository/example-org/ctrldb",
		"    caps: {maxMachineType: e2-medium, maxDiskGiB: 100, maxInstances: 3, maxLifetime: 8h, maxEstimatedUSDPerRun: 25}",
		"    monitoringTests: manual-only",
		"",
	}, "\n")
	if len(prefixes) > 1 {
		t.Fatal("at most one namespace")
	}
	if len(prefixes) == 1 {
		testIsolation = strings.Replace(testIsolation, "namePrefix: ctrldb-test-", "namePrefix: "+prefixes[0], 1)
		for _, suffix := range []string{"vpc", "subnet", "nat"} {
			testIsolation = strings.ReplaceAll(testIsolation, "ctrldb-test-"+suffix, prefixes[0]+suffix)
		}
	}
	manifest = strings.Replace(manifest, "spec:\n", "spec:\n"+testIsolation, 1)
	document, err := config.DecodeManifest([]byte(manifest))
	if err != nil {
		t.Fatalf("DecodeManifest() error = %v", err)
	}
	configuration, err := config.HarnessConfigurationFromManifest(document)
	if err != nil {
		t.Fatalf("HarnessConfigurationFromManifest() error = %v", err)
	}
	return configuration
}

func fixedClock() time.Time {
	// The connected SSH fixture chooses one real-time origin. Setenv prevents
	// parallel use; ordinary fixtures retain their deterministic historical time.
	if value := os.Getenv("CTRLDB_TEST_FIXTURE_TIME"); value != "" {
		at, err := time.Parse(time.RFC3339Nano, value)
		if err != nil {
			panic("invalid test fixture time")
		}
		return at
	}
	return time.Date(2026, 9, 6, 12, 0, 0, 0, time.UTC)
}

func assertReadFailure(t *testing.T, name string, err error, kind ReadFailureKind) {
	t.Helper()
	var failure *ReadError
	if !errors.As(err, &failure) || failure.Kind() != kind {
		t.Fatalf("%s error = %#v, want kind %q", name, err, kind)
	}
}

func assertReadOnlyCommands(t *testing.T, log string, request HarnessReadRequest) {
	t.Helper()
	var lines []string
	discoveries := 0
	for _, line := range strings.Split(strings.TrimSpace(log), "\n") {
		if strings.HasPrefix(line, "info ") {
			discoveries++
			continue
		}
		lines = append(lines, line)
	}
	if discoveries > 1 {
		t.Fatalf("SDK runtime discovered %d times", discoveries)
	}
	if len(lines) != len(observation.RequiredSchemas())*2 { // the test performs two complete observations
		t.Fatalf("command count = %d, want %d", len(lines), len(observation.RequiredSchemas())*2)
	}
	for _, line := range lines {
		for _, forbidden := range []string{" create ", " update ", " delete ", " enable ", " disable ", " execute ", "jobs execute", " ssh ", "auth login", "print-access-token", "--async", "--limit", "--page-size", "--configuration", "--impersonate-service-account"} {
			if strings.Contains(" "+line+" ", forbidden) {
				t.Fatalf("command admitted forbidden token %q: %s", forbidden, line)
			}
		}
		if strings.HasPrefix(line, "version ") || line == "version --format=json" {
			continue
		}
		if !strings.Contains(line, "--account="+request.Account) || !strings.Contains(line, "--project="+request.Configuration.Project()) {
			t.Fatalf("command lacks explicit identity/project: %s", line)
		}
		if strings.HasPrefix(line, "auth list ") && !strings.Contains(line, "--filter=account="+request.Account) {
			t.Fatalf("auth command lacks the exact account filter: %s", line)
		}
	}
}

func runReadHelper() {
	args := os.Args[1:]
	if len(args) > 0 && args[0] == sdkHelperMode {
		runSDKHelper(args[1:])
		return
	}
	output, stderr, exitCode := readHelperResponse(args)
	_, _ = io.WriteString(os.Stderr, stderr)
	_, _ = io.WriteString(os.Stdout, output)
	os.Exit(exitCode)
}

// sdkHelperMode marks a fake pinned-SDK interpreter invocation of this helper.
const sdkHelperMode = "__sdk"

// sdkIdentityFixtureMarker in a fake interpreter script means the fixture
// answers identity snapshots itself and must not be routed to the helper.
const sdkIdentityFixtureMarker = "# answers-sdk-identity"

// runSDKHelper answers the identity snapshot program from the same per-command
// fixtures, scripted responses and scenarios the four former gcloud identity
// commands used, logging those commands so call accounting stays comparable.
// Other programs have no default fake and fail.
func runSDKHelper(args []string) {
	if len(args) != 6 || args[0] != "-I" || args[1] != "-S" || args[2] != "-c" || args[3] != sdkIdentitySnapshotProgram {
		_, _ = io.WriteString(os.Stderr, "no fake SDK program")
		os.Exit(9)
	}
	var target sdkIdentitySnapshotTarget
	if json.Unmarshal([]byte(args[5]), &target) != nil {
		os.Exit(9)
	}
	common := commandContext{account: target.Account, project: target.Project}
	parts := []string{}
	for _, call := range []struct {
		name string
		args []string
	}{
		{"version", []string{"version", "--format=json"}},
		{"accounts", authArguments(common)},
		{"configuration", configurationArguments(common)},
		{"project", projectArguments(common)},
	} {
		output, stderr, exitCode := readHelperResponse(call.args)
		if exitCode != 0 || stderr != "" {
			_, _ = io.WriteString(os.Stderr, stderr)
			if exitCode == 0 {
				exitCode = 1
			}
			os.Exit(exitCode)
		}
		parts = append(parts, strconv.Quote(call.name)+":"+output)
	}
	_, _ = io.WriteString(os.Stdout, "{"+strings.Join(parts, ",")+"}")
}

// sdkHelperRoot is the SDK root a boundary resolves for this helper's
// executable layout (plain hard link, or the instrumented wrapper layout).
func sdkHelperRoot() string {
	self := os.Args[0]
	if filepath.Base(filepath.Dir(self)) == "instrumented" {
		return filepath.Dir(filepath.Dir(filepath.Dir(self)))
	}
	return filepath.Dir(filepath.Dir(self))
}

// writeSDKDispatcher installs the one stable fake interpreter of this SDK
// config. Each run resolves the fixture's currently scripted interpreter, so a
// cached runtime keeps honoring fixtures that are replaced mid-test. Plain
// identity snapshots go to this helper unless that interpreter carries
// sdkIdentityFixtureMarker; every other program goes to the interpreter.
func writeSDKDispatcher() string {
	path := filepath.Join(os.Getenv("CLOUDSDK_CONFIG"), "fake-python")
	helper := strconv.Quote(os.Args[0])
	// Resolve the scripted interpreter in the shell (no extra helper start-up
	// per SDK call); fixtures marshal `info` compactly with encoding/json.
	script := "#!/bin/sh\npy=$(sed -n 's/.*\"python_location\":\"\\([^\"]*\\)\".*/\\1/p' \"$CLOUDSDK_CONFIG/responses/info\" 2>/dev/null)\n" +
		"case \"$4\" in *\"SDK identity snapshot failed\"*) case \"$6\" in *'\"guard\"'*) ;; *)\n" +
		"  if [ -z \"$py\" ] || ! grep -q '" + sdkIdentityFixtureMarker + "' \"$py\"; then exec " + helper + " " + sdkHelperMode + " \"$@\"; fi;;\n" +
		"esac;; esac\n" +
		"[ -n \"$py\" ] || { echo 'no fake SDK program' >&2; exit 9; }\n" +
		"exec \"$py\" \"$@\"\n"
	if os.WriteFile(path, []byte(script), 0o700) != nil {
		os.Exit(9)
	}
	return path
}

func defaultSDKInfo() string { return fixtureSDKInfo("560.0.0") }

// fixtureSDKInfo is the fixture `gcloud info` of the given SDK release.
func fixtureSDKInfo(version string) string {
	raw, _ := json.Marshal(map[string]any{"basic": map[string]string{"python_location": writeSDKDispatcher(), "version": version}, "installation": map[string]string{"sdk_root": sdkHelperRoot()}})
	return string(raw)
}

func wrapScriptedSDKInfo(output string) string {
	var info map[string]any
	if json.Unmarshal([]byte(output), &info) != nil {
		return output
	}
	basic, ok := info["basic"].(map[string]any)
	python, _ := basic["python_location"].(string)
	if !ok || !filepath.IsAbs(python) {
		return output
	}
	basic["python_location"] = writeSDKDispatcher()
	raw, err := json.Marshal(info)
	if err != nil {
		return output
	}
	return string(raw)
}

func readHelperResponse(args []string) (string, string, int) {
	return readHelperResponseIn(os.Getenv("CLOUDSDK_CONFIG"), args)
}

// readHelperResponseIn is the fixture gcloud for an explicit SDK config. The
// scenario is the config directory name; each call is logged like a process.
func readHelperResponseIn(config string, args []string) (string, string, int) {
	return readHelperResponseLogged(config, args, true)
}

// readHelperResponseLogged optionally leaves the command log untouched, for
// emulated reads that have no gcloud equivalent in the legacy transport.
func readHelperResponseLogged(config string, args []string, record bool) (string, string, int) {
	scenario := filepath.Base(config)
	stderr := ""
	logPath := filepath.Join(config, "commands.log")
	if log, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); record && err == nil {
		_, _ = fmt.Fprintln(log, strings.Join(args, " "))
		_ = log.Close()
	} else if err == nil {
		_ = log.Close()
	}
	if output, exitCode, ok := scriptedHelperResponseIn(config, args); ok {
		if scenario == "pitr-byte-diagnostics" {
			stderr = "SYNTHETIC_PRIVATE_DIAGNOSTIC"
		}
		if len(args) > 0 && args[0] == "info" && exitCode == 0 {
			output = wrapScriptedSDKInfo(output)
		}
		return output, stderr, exitCode
	}
	if len(args) > 0 && args[0] == "info" {
		// Local discovery is the only source of the SDK release.
		switch {
		case scenario == "nonzero-secret":
			return "", "token=SYNTHETIC_SECRET_VALUE", 17
		case scenario == "oversized":
			return strings.Repeat("x", int(readStdoutLimit)+1), "", 0
		case scenario == "unsupported-version":
			return fixtureSDKInfo("561.0.0"), "", 0
		case strings.HasPrefix(scenario, "supported-version-"):
			return fixtureSDKInfo(strings.TrimPrefix(scenario, "supported-version-")), "", 0
		}
		return defaultSDKInfo(), "", 0
	}
	key := commandKey(args)
	if scenario == "pitr-byte-stall" && len(args) >= 2 && args[0] == "storage" && args[1] == "cat" {
		_, _ = io.WriteString(os.Stdout, "x")
		_ = os.WriteFile(filepath.Join(config, "byte-stream-started"), []byte("started"), 0600)
		time.Sleep(time.Minute)
		os.Exit(0)
	}
	if scenario == "timeout" && key == "version" {
		time.Sleep(time.Second)
	}
	if scenario == "missing-page" && key == "compute regions list" {
		return "", "", 18
	}
	if scenario == "partial-success-diagnostic" && key == "compute instances list" {
		stderr = "Some requests did not succeed"
	}
	output := helperOutput(key)
	if scenario == "oslogin-profile-drift" && key == "compute os-login describe-profile" {
		log, _ := os.ReadFile(logPath)
		if strings.Count(string(log), "compute os-login describe-profile") == 2 {
			output = strings.Replace(output, "operator_example_invalid", "replacement_user", 1)
		}
	}

	if scenario == "empty-buckets" && key == "storage buckets list" {
		output = `[]`
	}
	if scenario == "bootstrap-buckets" && key == "storage buckets list" {
		output = `[{
			"name":"example-project-ctrldb-audit","location":"US-CENTRAL1","generation":1700000000000000001
		},{
			"name":"example-project-ctrldb-state","location":"US-CENTRAL1","generation":1700000000000000002
		}]`
	}
	if scenario == "malformed" && key == "compute regions list" {
		output = `[`
	}
	if scenario == "trailing" && key == "compute regions list" {
		output += `{}`
	}
	if scenario == "duplicate-field" && key == "compute regions list" {
		output = `[ {"name":"us-central1","name":"other","status":"UP","selfLink":"https://compute.googleapis.com/compute/v1/projects/example-project/regions/us-central1"} ]`
	}
	if scenario == "unknown-field" && key == "compute regions list" {
		output = `[ {"name":"us-central1","status":"UP","selfLink":"https://compute.googleapis.com/compute/v1/projects/example-project/regions/us-central1","unexpected":true} ]`
	}
	if scenario == "duplicate-identity" && key == "compute regions list" {
		output = `[{"name":"us-central1","status":"UP","selfLink":"https://compute.googleapis.com/compute/v1/projects/example-project/regions/us-central1"},{"name":"us-central1","status":"UP","selfLink":"https://compute.googleapis.com/compute/v1/projects/example-project/regions/us-central1-copy"}]`
	}
	if scenario == "cross-project" && key == "compute regions list" {
		output = `[ {"name":"us-central1","status":"UP","selfLink":"https://compute.googleapis.com/compute/v1/projects/foreign-project/regions/us-central1"} ]`
	}
	if scenario == "cross-account" && key == "auth list" {
		output = `[{"account":"other@example.invalid"}]`
	}
	if scenario == "ambient-impersonation" && key == "config list" {
		output = `{"auth":{"impersonate_service_account":"impersonated@example-project.iam.gserviceaccount.com"},"core":{"account":"operator@example.invalid","project":"example-project"}}`
	}
	if scenario == "configuration-project-mismatch" && key == "config list" {
		output = `{"core":{"account":"operator@example.invalid","project":"foreign-project"}}`
	}
	if scenario == "cross-location" && key == "compute machine-types list" {
		output = `[ {"name":"e2-medium","zone":"https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-east1-b","guestCpus":2,"memoryMb":4096,"isSharedCpu":false,"selfLink":"https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-east1-b/machineTypes/e2-medium"} ]`
	}
	if scenario == "cross-location-project" && key == "compute machine-types list" {
		output = `[ {"name":"e2-medium","zone":"https://compute.googleapis.com/compute/v1/projects/foreign-project/zones/us-central1-a","guestCpus":2,"memoryMb":4096,"isSharedCpu":false,"selfLink":"https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/machineTypes/e2-medium"} ]`
	}
	if scenario == "unknown-api-state" && key == "services list" {
		output = `[{"config":{"name":"compute.googleapis.com"},"state":"STATE_UNSPECIFIED"}]`
	}
	if scenario == "malformed-api-name" && key == "services list" {
		output = `[{"config":{"name":"Compute.googleapis.com"},"state":"ENABLED"}]`
	}
	return output, stderr, 0
}

func commandKey(args []string) string {
	plain := make([]string, 0, len(args))
	for _, arg := range args {
		if strings.HasPrefix(arg, "--") {
			continue
		}
		plain = append(plain, arg)
	}
	candidates := []string{"compute os-login describe-profile", "compute machine-types list", "compute networks subnets list", "compute firewall-rules list", "compute resource-policies list", "iam service-accounts list", "storage buckets list", "run jobs list", "scheduler jobs list", "compute regions list", "compute zones list", "compute networks list", "compute routers list", "compute instances list", "compute disks list", "compute snapshots list", "compute addresses list", "iam roles list", "secrets list", "services list", "auth list", "config list", "projects describe", "version"}
	joined := strings.Join(plain, " ")
	for _, candidate := range candidates {
		if strings.HasPrefix(joined, candidate) {
			return candidate
		}
	}
	return "unknown"
}

func helperOutput(key string) string {
	switch key {
	case "compute os-login describe-profile":
		return `{"name":"123456789012345678901","posixAccounts":[{"username":"operator_example_invalid","uid":"1001234567","gid":"1001234567","primary":true,"operatingSystemType":"LINUX","homeDirectory":"/home/operator_example_invalid"}]}`

	case "version":
		return `{"Google Cloud SDK":"560.0.0","core":"2026.03.09"}`
	case "auth list":
		return `[{"account":"operator@example.invalid"}]`
	case "config list":
		return `{"core":{"account":"operator@example.invalid","project":"example-project"}}`
	case "projects describe":
		return `{"projectId":"example-project","projectNumber":"123456789","lifecycleState":"ACTIVE"}`
	case "compute regions list":
		return `[{"name":"us-central1","status":"UP","selfLink":"https://compute.googleapis.com/compute/v1/projects/example-project/regions/us-central1"},{"name":"us-east1","status":"UP","selfLink":"https://compute.googleapis.com/compute/v1/projects/example-project/regions/us-east1"}]`
	case "compute zones list":
		return `[{"name":"us-central1-a","region":"https://compute.googleapis.com/compute/v1/projects/example-project/regions/us-central1","status":"UP","selfLink":"https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a"},{"name":"us-east1-b","region":"https://compute.googleapis.com/compute/v1/projects/example-project/regions/us-east1","status":"DOWN","selfLink":"https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-east1-b"}]`
	case "compute machine-types list":
		return `[{"name":"e2-medium","zone":"https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a","guestCpus":2,"memoryMb":4096,"isSharedCpu":false,"selfLink":"https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/machineTypes/e2-medium"}]`
	case "compute networks list":
		return `[{"name":"ctrldb-test-vpc","selfLink":"https://compute.googleapis.com/compute/v1/projects/example-project/global/networks/ctrldb-test-vpc"}]`
	case "compute networks subnets list":
		return `[{"name":"ctrldb-test-subnet","region":"https://compute.googleapis.com/compute/v1/projects/example-project/regions/us-central1","ipCidrRange":"10.40.0.0/25","secondaryIpRanges":[{"ipCidrRange":"10.41.0.0/24"}],"selfLink":"https://compute.googleapis.com/compute/v1/projects/example-project/regions/us-central1/subnetworks/ctrldb-test-subnet"}]`
	case "compute routers list":
		return `[{"name":"ctrldb-test-router","region":"https://compute.googleapis.com/compute/v1/projects/example-project/regions/us-central1","nats":[{"name":"ctrldb-test-nat"}],"selfLink":"https://compute.googleapis.com/compute/v1/projects/example-project/regions/us-central1/routers/ctrldb-test-router"}]`
	case "compute firewall-rules list":
		return `[{"name":"public-mongodb","selfLink":"https://compute.googleapis.com/compute/v1/projects/example-project/global/firewalls/public-mongodb","direction":"INGRESS","disabled":false,"sourceRanges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"tcp","ports":["22"]},{"IPProtocol":"tcp","ports":["27017"]}]},{"name":"ctrldb-test-iap-ssh","selfLink":"https://compute.googleapis.com/compute/v1/projects/example-project/global/firewalls/ctrldb-test-iap-ssh","direction":"INGRESS","disabled":false,"sourceRanges":["35.235.240.0/20"],"allowed":[{"IPProtocol":"tcp","ports":["22"]}]}]`
	case "compute instances list":
		return `[{"name":"ctrldb-test-run-node","zone":"https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a","selfLink":"https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/instances/ctrldb-test-run-node"}]`
	case "compute disks list":
		return `[{"name":"ctrldb-test-run-data","zone":"https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a","selfLink":"https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/disks/ctrldb-test-run-data"}]`
	case "compute snapshots list":
		return `[{"name":"ctrldb-test-run-snapshot","selfLink":"https://compute.googleapis.com/compute/v1/projects/example-project/global/snapshots/ctrldb-test-run-snapshot"}]`
	case "compute addresses list":
		return `[{"name":"ctrldb-test-run-address","region":"https://compute.googleapis.com/compute/v1/projects/example-project/regions/us-central1","selfLink":"https://compute.googleapis.com/compute/v1/projects/example-project/regions/us-central1/addresses/ctrldb-test-run-address"}]`
	case "compute resource-policies list":
		return `[{"name":"ctrldb-test-run-policy","region":"https://compute.googleapis.com/compute/v1/projects/example-project/regions/us-central1","selfLink":"https://compute.googleapis.com/compute/v1/projects/example-project/regions/us-central1/resourcePolicies/ctrldb-test-run-policy"}]`
	case "iam service-accounts list":
		return `[{"email":"ctrldb-test-operator@example-project.iam.gserviceaccount.com","projectId":"example-project","uniqueId":"123456789012345678901"}]`
	case "iam roles list":
		return `[{"name":"projects/example-project/roles/ctrldbTestOperator","deleted":false}]`
	case "storage buckets list":
		return `[{"name":"example-project-ctrldb-state","location":"US-CENTRAL1","generation":1700000000000000002}]`
	case "secrets list":
		return `[{"name":"projects/example-project/secrets/ctrldb-test-run-secret"}]`
	case "run jobs list":
		return `[{"metadata":{"name":"ctrldb-test-wipe"}}]`
	case "scheduler jobs list":
		return `[{"name":"projects/example-project/locations/us-central1/jobs/ctrldb-test-wipe-schedule"}]`
	case "services list":
		return `[{"config":{"name":"compute.googleapis.com"},"state":"ENABLED"}]`
	default:
		return `[]`
	}
}

func TestSDKCallTimeoutDefaultsTo120Seconds(t *testing.T) {
	if defaultSDKCallTimeout != 120*time.Second || readTimeout != defaultSDKCallTimeout || iamMaxCommandTimeout != defaultSDKCallTimeout || networkStepTimeout != defaultSDKCallTimeout {
		t.Fatal("per-call SDK limit is not the reviewed 120 s")
	}
}
