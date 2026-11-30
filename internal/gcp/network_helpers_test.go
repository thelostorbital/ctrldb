// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/redact"
	"github.com/thelostorbital/ctrldb/internal/runner"
)

const (
	networkTestAccount  = "operator@example.invalid"
	networkTestProject  = "example-project"
	networkTestRegion   = "us-central1"
	networkTestZone     = "us-central1-a"
	networkTestBinding  = "d31f90cdb0354b17c102e948ef5b8ec579f97ff876ce03334714b146a719af7d"
	computeBase         = "https://www.googleapis.com/compute/v1/projects/example-project/"
	networkIncarnation  = "1001"
	subnetIncarnation   = "1002"
	routerIncarnation   = "1003"
	iapIncarnation      = "1004"
	internalIncarnation = "1005"
)

// goldenNetworkResources are the exact desired resources the M1-04 compiler
// emits for the shared fixture manifest (example-project, us-central1,
// 10.40.0.0/24). The fingerprints were captured from bootstrap.Compile and
// pin the adapter's descriptor mirror to the compiler.
func goldenNetworkResources() map[string]bootstrap.DesiredResource {
	network := "projects/example-project/global/networks/ctrldb-test-vpc"
	router := "projects/example-project/regions/us-central1/routers/ctrldb-test-router"
	golden := func(id string, kind bootstrap.ResourceKind, name, location, providerID, parent, fingerprint string) bootstrap.DesiredResource {
		return bootstrap.DesiredResource{ID: id, Kind: kind, Name: name, Project: networkTestProject, Location: location,
			ProviderID: providerID, ParentProviderID: parent, Permanence: bootstrap.PermanentSingleton, DesiredStateFingerprint: fingerprint}
	}
	return map[string]bootstrap.DesiredResource{
		"test-network": golden("test-network", bootstrap.ResourceNetwork, "ctrldb-test-vpc", "global", network, "",
			"72655d84df09ba0f76adab7cd6d06c34c3b7a64b3849cb2716c9a6f2678ba26a"),
		"test-subnet": golden("test-subnet", bootstrap.ResourceSubnetwork, "ctrldb-test-subnet", networkTestRegion,
			"projects/example-project/regions/us-central1/subnetworks/ctrldb-test-subnet", network,
			"40a97fdd0f4e9f1252c800128e86f86105fdf649298d57b26c415f995e7c4d3c"),
		"test-router": golden("test-router", bootstrap.ResourceRouter, "ctrldb-test-router", networkTestRegion, router, network,
			"904ea6c085482e038ac2667f4e8cbcde1be532148d6f51719ee3dac1a320ede4"),
		"test-nat": golden("test-nat", bootstrap.ResourceNAT, "ctrldb-test-nat", networkTestRegion, router+"/nats/ctrldb-test-nat", router,
			"5147b853a5dbb2bf15edc023ac928cb4ecea6b4ac7a20208fdda74255386f08c"),
		"test-iap-firewall": golden("test-iap-firewall", bootstrap.ResourceFirewall, "ctrldb-test-iap-ssh", "global",
			"projects/example-project/global/firewalls/ctrldb-test-iap-ssh", network,
			"6c4eb5096ad2b4368afce138710ef7a9f766b4b715b14dbce4529fc4130964e1"),
		"test-internal-firewall": golden("test-internal-firewall", bootstrap.ResourceFirewall, "ctrldb-test-internal", "global",
			"projects/example-project/global/firewalls/ctrldb-test-internal", network,
			"b65581decc34e5d37b4f7a6d01e3ce7f2ae97a8ea68cc968aded6de1cf4a8183"),
	}
}

func networkStepResources(kind bootstrap.IntentKind) []bootstrap.DesiredResource {
	golden := goldenNetworkResources()
	ids := networkIntentSteps[kind].resources
	result := make([]bootstrap.DesiredResource, 0, len(ids))
	for _, id := range ids {
		result = append(result, golden[id])
	}
	return result
}

func networkIntent(kind bootstrap.IntentKind) bootstrap.StepIntent {
	definition := networkIntentSteps[kind]
	return bootstrap.StepIntent{
		StepID: definition.stepID, Kind: kind, EnvelopeBindingSHA256: networkTestBinding, ExecutingIdentity: domain.IdentityHuman,
		ResourceIDs: append([]string(nil), definition.resources...), Dependencies: []string{"k5-lock-round-trip"},
		Preconditions: []string{"fresh-observation"}, Verification: []string{"exact"},
		Retry:          domain.RetryPolicy{MaxAttempts: 3, InitialBackoffSeconds: 5, MaxBackoffSeconds: 20},
		TimeoutSeconds: 60, CancelSafe: true, Compensation: "delete only recorded resources", PointOfNoReturn: bootstrap.PONRReversible,
	}
}

func networkPreflight(t *testing.T, subnets []observation.SubnetRange) observation.HarnessPreflight {
	t.Helper()
	required := bootstrap.RequiredAPIs()
	services := make([]observation.APIService, len(required))
	for index, service := range required {
		services[index] = observation.APIService{Name: service, State: observation.APIEnabled}
	}
	observedAt := fixedClock().Add(-time.Minute)
	preflight, err := observation.NewHarnessPreflight(observation.Seed{
		Account: networkTestAccount, Project: networkTestProject, Region: networkTestRegion, Zone: networkTestZone,
		GcloudVersion: observation.SupportedGcloudVersion, CompletenessPolicy: observation.GcloudCompletenessPolicy,
		ObservedAt: observedAt, ValidUntil: observedAt.Add(5 * time.Minute), Schemas: observation.RequiredSchemas(),
		Regions: []observation.Region{{Name: networkTestRegion, Availability: observation.AvailabilityUp, ProviderID: "projects/example-project/regions/us-central1"}},
		Zones:   []observation.Zone{{Name: networkTestZone, Region: networkTestRegion, Availability: observation.AvailabilityUp, ProviderID: "projects/example-project/zones/us-central1-a"}},
		MachineTypes: []observation.MachineType{{Name: "e2-medium", Zone: networkTestZone, GuestCPUs: 2, MemoryMiB: 4096,
			ProviderID: "projects/example-project/zones/us-central1-a/machineTypes/e2-medium"}},
		SubnetRanges: subnets, APIs: services, Exhaustive: true,
	})
	if err != nil {
		t.Fatalf("observation.NewHarnessPreflight() error = %v", err)
	}
	return preflight
}

// networkFixture caches the immutable configuration and preflight; every
// getter returns detached values, so sharing them across tests is safe.
var networkFixture struct {
	once          sync.Once
	configuration config.HarnessConfiguration
	preflight     observation.HarnessPreflight
}

func networkTarget(t *testing.T) NetworkTarget {
	t.Helper()
	networkFixture.once.Do(func() {
		networkFixture.configuration = validHarnessConfiguration(t)
		networkFixture.preflight = networkPreflight(t, nil)
	})
	return NetworkTarget{Account: networkTestAccount, Configuration: networkFixture.configuration, Preflight: networkFixture.preflight}
}

func networkAuthorization(intent bootstrap.StepIntent, preflight observation.HarnessPreflight) NetworkMutationAuthorization {
	return NetworkMutationAuthorization{
		PlanDocumentSHA256: strings.Repeat("1", 64), PlanV1Hash: strings.Repeat("2", 64), EnvelopeBindingSHA256: intent.EnvelopeBindingSHA256,
		OperationID: "op-20260906-0001", StepID: intent.StepID, Attempt: 1, ClaimGeneration: 1, ExecutingIdentity: domain.IdentityHuman,
		ObservationRevision: preflight.Revision(), ObservedAt: preflight.ObservedAt(), ValidUntil: preflight.ValidUntil(), Now: fixedClock(),
	}
}

type networkFakeStep struct {
	stdout   string
	stderr   string
	exitCode int
	err      error
}

// networkFake is a package-owned runner double. Production code can only
// obtain the sealed process boundary; this double is reachable solely through
// the unexported client field from tests in this package.
type networkFake struct {
	script []networkFakeStep
	calls  [][]string
}

func (fake *networkFake) Run(_ context.Context, request runner.Request) (runner.Result, error) {
	fake.calls = append(fake.calls, append([]string(nil), request.Arguments...))
	if len(fake.script) == 0 {
		return runner.Result{}, errors.New("unexpected command")
	}
	step := fake.script[0]
	fake.script = fake.script[1:]
	if step.err != nil {
		return runner.Result{ExitCode: -1}, step.err
	}
	return runner.Result{ExitCode: step.exitCode, Stdout: []byte(step.stdout), Stderr: redact.Sanitize(step.stderr)}, nil
}

func testNetworkClient(t *testing.T, script ...networkFakeStep) (*NetworkClient, *networkFake) {
	t.Helper()
	client, err := NewNetworkClient(NetworkClientOptions{
		GoogleCredentialsFile: filepath.Join(t.TempDir(), "application_default_credentials.json"),
		CommandTimeout:        5 * time.Second, Clock: fixedClock,
	})
	if err != nil {
		t.Fatalf("NewNetworkClient() error = %v", err)
	}
	fake := &networkFake{script: script}
	r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", networkTestAccount), identityProjectFixture, 200)
	base := r.base
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" {
			return base.RoundTrip(req)
		}
		if res, ok := simulateNativeNetworkWrite(t, req, fake); ok {
			return res, nil
		}
		return scriptedNetworkRead(req, fake)
	})
	client.googleIdentity = r
	return client, fake
}

// networkReadCommands names the gcloud command group of each compute
// collection a scripted network read stands for.
var networkReadCommands = map[string][]string{
	"networks": {"networks"}, "subnetworks": {"networks", "subnets"}, "routers": {"routers"},
	"firewalls": {"firewall-rules"}, "routes": {"routes"}, "operations": {"operations"},
}

// scriptedNetworkRead serves one official-client compute read from the next
// scripted step, recorded as the equivalent gcloud command: a list's JSON
// array becomes the API page, anything else reaches the client unchanged.
func scriptedNetworkRead(req *http.Request, fake *networkFake) (*http.Response, error) {
	respond := func(status int, body string) (*http.Response, error) {
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	}
	parts := strings.Split(strings.TrimPrefix(req.URL.Path, "/compute/v1/projects/"), "/")
	last := parts[len(parts)-1]
	args := []string{"compute"}
	list, aggregated, nats := false, false, false
	switch {
	case len(parts) == 3 && parts[1] == "aggregated" && networkAggregatedCommands[last] != nil:
		args, aggregated = append(append(args, networkAggregatedCommands[last]...), "list"), true
		// Record the per-item field mask as the legacy list's projection.
		if m := regexp.MustCompile(`items/\*\(` + last + `\(([^()]*(?:\([^()]*\)[^()]*)*)\)`).FindStringSubmatch(req.URL.Query().Get("fields")); m != nil {
			args = append(args, "--format=json("+m[1]+")")
		}
	case len(parts) >= 2 && parts[len(parts)-2] == "routers" && strings.HasPrefix(req.URL.Query().Get("fields"), "nats("):
		// A router's NATs are read through the router; the legacy command
		// listed them.
		args, nats = append(args, "routers", "nats", "list", "--router="+last), true
	case networkReadCommands[last] != nil:
		args, list = append(append(args, networkReadCommands[last]...), "list"), true
	case strings.HasSuffix(last, "getRouterStatus") || last == "getRouterStatus":
		args = append(args, "routers", "get-status", parts[len(parts)-2])
	case len(parts) >= 2 && networkReadCommands[parts[len(parts)-2]] != nil:
		args = append(append(args, networkReadCommands[parts[len(parts)-2]]...), "describe", last)
	default:
		args = append(args, "unsupported", req.URL.Path)
	}
	if filter := req.URL.Query().Get("filter"); filter != "" {
		args = append(args, "--filter="+filter)
	}
	args = append(args, networkRequestScope(parts, list)...)
	result, err := fake.Run(req.Context(), runner.Request{Arguments: args})
	if err != nil || result.ExitCode != 0 {
		return respond(503, `{"error":{"code":503,"message":"scripted failure"}}`)
	}
	// A JSON array is the scripted list and becomes the page's items, byte
	// for byte (duplicate keys and size survive); an object in its place
	// stays an object where the page needs an array. Anything else,
	// including null, reaches the client unchanged as a malformed page.
	if list || aggregated || nats {
		trimmed := strings.TrimSpace(string(result.Stdout))
		var rows []json.RawMessage
		isRows := json.Unmarshal(result.Stdout, &rows) == nil && rows != nil
		if isRows || (strings.HasPrefix(trimmed, "{") && json.Valid(result.Stdout)) {
			field := "items"
			if nats {
				field = "nats"
			}
			var page strings.Builder
			page.WriteString("{")
			switch {
			case isRows && len(rows) == 0:
			case isRows && aggregated:
				scopes, _ := json.Marshal(aggregatedNetworkRows(last, rows))
				page.WriteString(`"items":` + string(scopes))
			default:
				page.WriteString(`"` + field + `":` + string(result.Stdout))
			}
			if result.Stderr.String() != "" {
				if page.Len() > 1 {
					page.WriteString(",")
				}
				if aggregated {
					// gcloud warned of a partial aggregated list: the API
					// names the unreachable scope.
					page.WriteString(`"unreachables":["zones/us-central1-b"]`)
				} else {
					// gcloud printed the page's provider warning.
					page.WriteString(`"warning":{"code":"UNREACHABLE"}`)
				}
			}
			page.WriteString("}")
			return respond(200, page.String())
		}
	}
	return respond(200, string(result.Stdout))
}

// networkRequestScope records the region and project a compute request path
// names, as the legacy command's scope flags did.
func networkRequestScope(parts []string, list bool) []string {
	var scope []string
	for i := 1; i+1 < len(parts); i++ {
		if parts[i] == "regions" {
			if list {
				scope = append(scope, "--regions="+parts[i+1])
			} else {
				scope = append(scope, "--region="+parts[i+1])
			}
			break
		}
	}
	return append(scope, "--project="+parts[0])
}

// networkAggregatedCommands names the gcloud list of each aggregated compute
// collection a scripted dependency read stands for.
var networkAggregatedCommands = map[string][]string{
	"instances": {"instances"}, "addresses": {"addresses"}, "forwardingRules": {"forwarding-rules"},
	"routers": {"routers"}, "subnetworks": {"networks", "subnets"},
}

// aggregatedNetworkRows groups scripted rows by the scope their zone or
// region names; a row without one belongs to the fixture zone (instances) or
// region (everything else).
func aggregatedNetworkRows(collection string, rows []json.RawMessage) map[string]map[string][]json.RawMessage {
	scopes := map[string]map[string][]json.RawMessage{}
	for _, row := range rows {
		var location struct{ Zone, Region string }
		_ = json.Unmarshal(row, &location)
		scope := "regions/" + networkTestRegion
		if collection == "instances" {
			scope = "zones/" + networkTestZone
		}
		if location.Zone != "" {
			scope = "zones/" + location.Zone[strings.LastIndex(location.Zone, "/")+1:]
		} else if location.Region != "" {
			scope = "regions/" + location.Region[strings.LastIndex(location.Region, "/")+1:]
		}
		if scopes[scope] == nil {
			scopes[scope] = map[string][]json.RawMessage{}
		}
		scopes[scope][collection] = append(scopes[scope][collection], row)
	}
	return scopes
}

func ok(stdout string) networkFakeStep { return networkFakeStep{stdout: stdout} }

// Present-state fixtures equal to the desired state.
const (
	presentNetwork  = `[{"id":"` + networkIncarnation + `","name":"ctrldb-test-vpc","selfLink":"` + computeBase + `global/networks/ctrldb-test-vpc","autoCreateSubnetworks":false,"description":"ctrldb-ownership/v1 workflow=WF-TEST-01 permanence=permanent-singleton resource=test-network fingerprint=72655d84df09ba0f76adab7cd6d06c34c3b7a64b3849cb2716c9a6f2678ba26a"}]`
	presentSubnet   = `[{"id":"` + subnetIncarnation + `","name":"ctrldb-test-subnet","selfLink":"` + computeBase + `regions/us-central1/subnetworks/ctrldb-test-subnet","region":"` + computeBase + `regions/us-central1","network":"` + computeBase + `global/networks/ctrldb-test-vpc","ipCidrRange":"10.40.0.0/24","privateIpGoogleAccess":true,"purpose":"PRIVATE","stackType":"IPV4_ONLY","enableFlowLogs":false}]`
	presentRouter   = `[{"id":"` + routerIncarnation + `","name":"ctrldb-test-router","selfLink":"` + computeBase + `regions/us-central1/routers/ctrldb-test-router","region":"` + computeBase + `regions/us-central1","network":"` + computeBase + `global/networks/ctrldb-test-vpc"}]`
	presentNAT      = `[{"name":"ctrldb-test-nat","natIpAllocateOption":"AUTO_ONLY","sourceSubnetworkIpRangesToNat":"ALL_SUBNETWORKS_ALL_IP_RANGES","type":"PUBLIC"}]`
	presentNATOwner = `[{"id":"` + routerIncarnation + `","name":"ctrldb-test-router","selfLink":"` + computeBase + `regions/us-central1/routers/ctrldb-test-router","region":"` + computeBase + `regions/us-central1","network":"` + computeBase + `global/networks/ctrldb-test-vpc","nats":` + presentNAT + `}]`
	presentStatus   = `{"result":{"network":"` + computeBase + `global/networks/ctrldb-test-vpc","natStatus":[{"name":"ctrldb-test-nat","minExtraNatIpsNeeded":0}]}}`
)

func presentFirewall(id string) string {
	golden := goldenNetworkResources()[id]
	description := networkOwnershipDescription(golden)
	source := `"sourceRanges":["35.235.240.0/20"]`
	port := "22"
	if id == "test-internal-firewall" {
		source = `"sourceTags":["ctrldb-test-node"]`
		port = "27017"
	}
	incarnation := iapIncarnation
	if id == "test-internal-firewall" {
		incarnation = internalIncarnation
	}
	return `[{"id":"` + incarnation + `","name":"` + golden.Name + `","selfLink":"` + computeBase + `global/firewalls/` + golden.Name + `","network":"` + computeBase +
		`global/networks/ctrldb-test-vpc","direction":"INGRESS","disabled":false,"priority":1000,"description":"` + description + `",` + source +
		`,"targetTags":["ctrldb-test-node"],"allowed":[{"IPProtocol":"tcp","ports":["` + port + `"]}],"logConfig":{"enable":false}}]`
}

func presentObservations(kind bootstrap.IntentKind) [][]networkFakeStep {
	switch kind {
	case bootstrap.IntentNetwork:
		return [][]networkFakeStep{{ok(presentNetwork)}}
	case bootstrap.IntentSubnet:
		return [][]networkFakeStep{{ok(presentSubnet)}}
	case bootstrap.IntentNAT:
		return [][]networkFakeStep{{ok(presentRouter)}, {ok(presentNAT), ok(presentNATOwner), ok(presentStatus)}}
	default:
		return [][]networkFakeStep{{ok(presentFirewall("test-iap-firewall"))}, {ok(presentFirewall("test-internal-firewall"))}}
	}
}

// createScript is observe(absent) -> create -> observe(present) per resource.
func createScript(kind bootstrap.IntentKind) []networkFakeStep {
	var script []networkFakeStep
	for index, present := range presentObservations(kind) {
		script = append(script, ok("[]"))
		if kind == bootstrap.IntentSubnet && index == 0 {
			script = append(script, ok("[]"))
		}
		switch kind {
		case bootstrap.IntentNetwork:
			script = append(script, ok("[]"), ok("[]"), ok(networkCreationFixture()), ok(networkInsertionFixture()), ok(networkRoutesFixture()))
		case bootstrap.IntentSubnet:
			script = append(script, ok("[]"), ok(networkRoutesFixture()), ok("[]"), ok(subnetCreationFixture()), ok(subnetInsertionFixture()), ok(subnetRoutesFixture()))
		case bootstrap.IntentFirewall:
			id := []string{"test-iap-firewall", "test-internal-firewall"}[index]
			script = append(script, ok("[]"), ok(firewallCreationFixture(id)), ok(firewallInsertionFixture(id)))
		case bootstrap.IntentNAT:
			if index == 0 {
				script = append(script, ok("[]"), ok(routerCreationFixture()), ok(routerInsertionFixture()))
			} else {
				script = append(script, ok(""))
			}
		default:
			script = append(script, ok(""))
		}
		script = append(script, present...)
	}
	return script
}

func presentScript(kind bootstrap.IntentKind) []networkFakeStep {
	var script []networkFakeStep
	for _, present := range presentObservations(kind) {
		script = append(script, present...)
	}
	return script
}

func assertNetworkFailure(t *testing.T, name string, err error, kind NetworkFailureKind, mutation domain.MutationObservation) {
	t.Helper()
	var failure *NetworkError
	if !errors.As(err, &failure) || failure.Kind() != kind || failure.Mutation() != mutation || !errors.Is(err, ErrNetworkRejected) {
		t.Fatalf("%s error = %#v, want kind %q mutation %q", name, err, kind, mutation)
	}
	if !failure.Class().Valid() || strings.Contains(err.Error(), "SYNTHETIC") {
		t.Fatalf("%s error class = %q (%v)", name, failure.Class(), err)
	}
	if (failure.Class() == domain.RetryFailureTransient) != (kind == NetworkFailureProcess || kind == NetworkFailureUnverified) {
		t.Fatalf("%s class = %q for kind %q", name, failure.Class(), kind)
	}
}

func assertNoCreate(t *testing.T, calls [][]string) {
	t.Helper()
	for _, call := range calls {
		for _, argument := range call {
			if argument == "create" || argument == "delete" || argument == "update" {
				t.Fatalf("mutation command rendered: %q", call)
			}
		}
	}
}

func encodeCalls(t *testing.T, calls [][]string) string {
	t.Helper()
	var builder strings.Builder
	for _, call := range calls {
		encoded, err := json.Marshal(call)
		if err != nil {
			t.Fatalf("json.Marshal(argv) error = %v", err)
		}
		builder.Write(encoded)
		builder.WriteString("\n")
	}
	return builder.String()
}

func readGoldenArgv(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "network-argv", name+".jsonl"))
	if err != nil {
		t.Fatalf("read golden argv: %v", err)
	}
	return string(data)
}
