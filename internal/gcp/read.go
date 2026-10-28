// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/runner"
)

// sdkCallTimeout bounds one gcloud or pinned-SDK process and the matching
// dispatch/receipt windows. It is defaultSDKCallTimeout in every build; the
// package tests shorten it so deliberately stalled fixtures fail fast.
var sdkCallTimeout = defaultSDKCallTimeout

const (
	// defaultSDKCallTimeout: gcloud is a Python program whose start-up is
	// CPU-bound; on a loaded workstation a normally 2-3 s call can exceed
	// 30 s. Evidence windows still bound every step independently.
	defaultSDKCallTimeout = 120 * time.Second
	readTimeout           = defaultSDKCallTimeout
	readStdoutLimit       = 8 << 20
	readStderrLimit       = 64 << 10
)

var (
	ErrReadRejected = errors.New("gcp read request rejected")
	accountPattern  = regexp.MustCompile(`^[^[:space:]@]+@[^[:space:]@]+$`)
	servicePattern  = regexp.MustCompile(`^[a-z][a-z0-9-]*\.googleapis\.com$`)
)

type ReadFailureKind string

const (
	ReadFailureInvalid     ReadFailureKind = "invalid"
	ReadFailureProcess     ReadFailureKind = "process"
	ReadFailureSchema      ReadFailureKind = "schema"
	ReadFailureIdentity    ReadFailureKind = "identity"
	ReadFailureUnsupported ReadFailureKind = "unsupported"
)

type ReadError struct {
	kind          ReadFailureKind
	source        string
	processReason string
}

func (failure *ReadError) Error() string {
	if failure == nil || failure.source == "" {
		return "gcp read failed"
	}
	message := "gcp read failed (" + string(failure.kind) + "): " + failure.source
	if failure.processReason != "" {
		message += ": " + failure.processReason
	}
	return message
}

func (failure *ReadError) Unwrap() error { return ErrReadRejected }
func (failure *ReadError) Kind() ReadFailureKind {
	if failure == nil {
		return ""
	}
	return failure.kind
}

type ReadClientOptions struct {
	// GoogleCredentialsFile explicitly selects the official Go identity reader.
	// Empty retains the legacy boundary during incremental migration. There is
	// no runtime fallback when a selected Go reader fails.
	GoogleCredentialsFile string
	GcloudPath            string
	SearchPath            string
	Home                  string
	CloudSDKConfig        string
	Locale                string
	CommandTimeout        time.Duration
	EvidenceTTL           time.Duration
	// PricingEvidenceTTL is the price-quote lifetime; zero uses EvidenceTTL.
	PricingEvidenceTTL time.Duration
	Clock              func() time.Time
	// SDKWorkers runs reads of the discovered pinned SDK in persistent
	// workers instead of one process each (see process.go).
	SDKWorkers bool
}

// ReadClient exposes closed read-only inventory and identity operations. It
// has no generic command or mutation method.
type ReadClient struct {
	googleIdentity *googleIdentityReader
	boundary       *processBoundary
	executable     string
	environment    []runner.EnvironmentVariable
	evidenceTTL    time.Duration
	pricingTTL     time.Duration
	runtimes       *sdkRuntimeCache
	commandTimeout time.Duration
	clock          func() time.Time
	// identities, when set by a long operation, reuses recent identity
	// snapshots like other dependency checks; nil re-reads every time.
	identities *identityReuse
	sdkWorkers bool
}

// pricingLifetime is how long price quotes and their derived quantities stay
// valid. It never applies to resource or permission evidence.
func (client *ReadClient) pricingLifetime() time.Duration {
	if client.pricingTTL > 0 {
		return client.pricingTTL
	}
	return client.evidenceTTL
}

func NewReadClient(options ReadClientOptions) (*ReadClient, error) {
	if options.GoogleCredentialsFile != "" && !filepath.IsAbs(options.GoogleCredentialsFile) {
		return nil, &ReadError{kind: ReadFailureInvalid, source: "Google credentials selection"}
	}
	if options.CommandTimeout <= 0 || options.CommandTimeout > readTimeout ||
		options.EvidenceTTL <= 0 || options.EvidenceTTL > observation.MaxEvidenceLifetime || options.Clock == nil ||
		options.PricingEvidenceTTL < 0 || options.PricingEvidenceTTL > observation.MaxPricingEvidenceLifetime || (options.PricingEvidenceTTL > 0 && options.PricingEvidenceTTL < options.EvidenceTTL) {
		return nil, &ReadError{kind: ReadFailureInvalid, source: "client options"}
	}
	if options.Locale != "C.UTF-8" && options.Locale != "en_US.UTF-8" {
		return nil, &ReadError{kind: ReadFailureInvalid, source: "client options"}
	}
	environment := []runner.EnvironmentVariable{
		{Name: "PATH", Value: options.SearchPath},
		{Name: "HOME", Value: options.Home},
		{Name: "CLOUDSDK_CONFIG", Value: options.CloudSDKConfig},
		{Name: "CLOUDSDK_CORE_DISABLE_PROMPTS", Value: "1"},
		{Name: "CLOUDSDK_CORE_DISABLE_USAGE_REPORTING", Value: "1"},
		{Name: "NO_COLOR", Value: "1"},
		{Name: "LC_ALL", Value: options.Locale},
	}
	boundary, err := newProcessBoundary(options.GcloudPath, environment)
	if err != nil {
		return nil, &ReadError{kind: ReadFailureInvalid, source: "process boundary"}
	}
	var identity *googleIdentityReader
	if options.GoogleCredentialsFile != "" {
		identity = newGoogleIdentityReader(options.GoogleCredentialsFile)
	}
	return &ReadClient{
		googleIdentity: identity,
		boundary:       boundary, executable: options.GcloudPath,
		environment: append([]runner.EnvironmentVariable(nil), environment...),
		evidenceTTL: options.EvidenceTTL, pricingTTL: options.PricingEvidenceTTL, runtimes: &sdkRuntimeCache{}, commandTimeout: options.CommandTimeout, clock: options.Clock,
		sdkWorkers: options.SDKWorkers,
	}, nil
}

type HarnessReadRequest struct {
	Account       string
	Configuration config.HarnessConfiguration
	RequiredAPIs  []string
}

// ObserveHarness runs the complete, fixed, read-only WF-TEST-01 preflight.
// Any missing or failed source prevents construction of exhaustive evidence.
func (client *ReadClient) ObserveHarness(ctx context.Context, request HarnessReadRequest) (observation.HarnessPreflight, error) {
	if client == nil || ctx == nil || !accountPattern.MatchString(request.Account) {
		return observation.HarnessPreflight{}, &ReadError{kind: ReadFailureInvalid, source: "read context"}
	}
	configuration := request.Configuration
	if configuration.Project() == "" || configuration.Region() == "" || configuration.Zone() == "" {
		return observation.HarnessPreflight{}, &ReadError{kind: ReadFailureInvalid, source: "read context"}
	}
	requiredAPIs, err := validateRequiredAPIs(request.RequiredAPIs)
	if err != nil {
		return observation.HarnessPreflight{}, err
	}
	observedAt := client.clock().UTC()
	if observedAt.IsZero() {
		return observation.HarnessPreflight{}, &ReadError{kind: ReadFailureInvalid, source: "observation clock"}
	}

	common := commandContext{account: request.Account, project: configuration.Project(), region: configuration.Region(), zone: configuration.Zone()}
	common, version, err := client.readIdentity(ctx, common)
	if err != nil {
		return observation.HarnessPreflight{}, err
	}

	regions, err := client.readRegions(ctx, common)
	if err != nil {
		return observation.HarnessPreflight{}, err
	}
	zones, err := client.readZones(ctx, common)
	if err != nil {
		return observation.HarnessPreflight{}, err
	}
	machines, err := client.readMachineTypes(ctx, common)
	if err != nil {
		return observation.HarnessPreflight{}, err
	}
	subnets, subnetResources, err := client.readSubnets(ctx, common)
	if err != nil {
		return observation.HarnessPreflight{}, err
	}
	resources := append([]observation.Resource(nil), subnetResources...)
	firewalls, firewallResources, err := client.readFirewalls(ctx, common)
	if err != nil {
		return observation.HarnessPreflight{}, err
	}
	resources = append(resources, firewallResources...)

	resourceReaders := []func(context.Context, commandContext) ([]observation.Resource, error){
		client.readNetworks, client.readRouters, client.readInstances, client.readDisks,
		client.readSnapshots, client.readAddresses, client.readResourcePolicies,
		client.readServiceAccounts, client.readRoles, client.readBuckets, client.readSecrets,
		client.readRunJobs, client.readSchedulerJobs,
	}
	for _, read := range resourceReaders {
		items, readErr := read(ctx, common)
		if readErr != nil {
			return observation.HarnessPreflight{}, readErr
		}
		resources = append(resources, items...)
	}
	apis, err := client.readAPIs(ctx, common, requiredAPIs)
	if err != nil {
		return observation.HarnessPreflight{}, err
	}

	preflight, err := observation.NewHarnessPreflight(observation.Seed{
		Account: request.Account, Project: configuration.Project(), Region: configuration.Region(), Zone: configuration.Zone(),
		GcloudVersion: version, CompletenessPolicy: observation.GcloudCompletenessPolicy,
		ObservedAt: observedAt, ValidUntil: observedAt.Add(client.evidenceTTL),
		Schemas: observation.RequiredSchemas(), Regions: regions, Zones: zones, MachineTypes: machines,
		SubnetRanges: subnets, Resources: resources, APIs: apis, Firewalls: firewalls, Exhaustive: true,
	})
	if err != nil {
		return observation.HarnessPreflight{}, &ReadError{kind: ReadFailureSchema, source: "normalized preflight"}
	}
	return preflight, nil
}

// readIdentity verifies SDK compatibility, selected credentials, effective
// configuration and the authoritative project identity without inventory. One
// selected transport reads the identity snapshot: official Go clients for the
// CLI, or the legacy SDK boundary during migration. Identity reuse remains
// explicit and operation-scoped; ordinary reads observe the provider afresh.
func (client *ReadClient) readIdentity(ctx context.Context, common commandContext) (commandContext, string, error) {
	runtime, err := client.sdkRuntime(ctx)
	if err != nil {
		return commandContext{}, "", err
	}
	result, err := client.identitySnapshot(ctx, runtime, sdkIdentitySnapshotTarget{Account: common.account, Project: common.project})
	if err != nil || result.Stderr.String() != "" {
		failure := &ReadError{kind: ReadFailureProcess, source: schemaIdentity}
		var processErr *processFailure
		if errors.As(err, &processErr) {
			failure.processReason = processErr.Error()
		}
		return commandContext{}, "", failure
	}
	var wire map[string]json.RawMessage
	if decodeProviderJSON(result.Stdout, &wire, false) != nil || len(wire) != 4 {
		return commandContext{}, "", &ReadError{kind: ReadFailureIdentity, source: schemaIdentity}
	}
	version, err := parseVersion(wire["version"])
	if err != nil || !observation.IsSupportedGcloudVersion(version) {
		return commandContext{}, "", &ReadError{kind: ReadFailureUnsupported, source: schemaVersion}
	}
	if verifyAuth(wire["accounts"], common.account) != nil {
		return commandContext{}, "", &ReadError{kind: ReadFailureIdentity, source: schemaAuth}
	}
	if verifyConfiguration(wire["configuration"], common.account, common.project) != nil {
		return commandContext{}, "", &ReadError{kind: ReadFailureIdentity, source: schemaConfiguration}
	}
	projectNumber, err := verifiedProjectNumber(wire["project"], common.project)
	if err != nil {
		return commandContext{}, "", &ReadError{kind: ReadFailureIdentity, source: schemaProject}
	}
	common.projectNumber = projectNumber
	return common, version, nil
}

// sdkRuntime returns the pinned SDK runtime, discovered once per client and
// re-verified (executable and interpreter identity) on every use.
func (client *ReadClient) sdkRuntime(ctx context.Context) (sdkRuntime, error) {
	fail := &ReadError{kind: ReadFailureProcess, source: "sdk runtime"}
	if client == nil || client.boundary == nil || ctx == nil || ctx.Err() != nil {
		return sdkRuntime{}, fail
	}
	if client.runtimes != nil {
		client.runtimes.mu.Lock()
		defer client.runtimes.mu.Unlock()
		if client.runtimes.runtime != nil && client.runtimes.runtime.matches(client.boundary) {
			return *client.runtimes.runtime, nil
		}
	}
	runtime, err := discoverSDKRuntime(ctx, client.boundary, client.identitySnapshotRequest())
	if err != nil {
		var processErr *processFailure
		if errors.As(err, &processErr) {
			fail.processReason = processErr.Error()
		}
		return sdkRuntime{}, fail
	}
	if client.runtimes != nil {
		client.runtimes.runtime = &runtime
	}
	if client.sdkWorkers {
		enableSDKWorkers(client.boundary, runtime)
	}
	return runtime, nil
}

type sdkRuntimeCache struct {
	mu      sync.Mutex
	runtime *sdkRuntime
}

// readDedupWindow collapses an identical read issued again shortly after,
// such as the second pass of a read-twice stability check, in a long
// operation. Polling loops still progress once the window passes.
const readDedupWindow = 5 * time.Second

// stableReads are resource reads a long operation may reuse until it mutates
// a kind that changes the resource read: each resource is checked once and
// then trusted (owner decision 2026-10-13). Every other read, including all
// polling of instances and serial output, keeps the short duplicate window
// only. Deletions ("all") invalidate every entry.
var stableReads = []struct {
	prefix []string
	kinds  []string
}{
	{[]string{"resource-manager", "org-policies", "describe"}, []string{"services"}},
	{[]string{"compute", "images"}, []string{"services"}},
	{[]string{"compute", "machine-types"}, []string{"services"}},
	{[]string{"iam", "roles", "describe"}, []string{"iam", "escrow"}},
	// The transfer identity's own policy changes with the DR delegation.
	{[]string{"iam", "service-accounts"}, []string{"identity", "transfer"}},
	{[]string{"projects", "get-iam-policy"}, []string{"iam", "identity"}},
	// Subnet inserts are network mutations; nothing else changes a network
	// or subnet description.
	{[]string{"compute", "networks"}, []string{"network"}},
	// A VM can change a router's allocated NAT addresses.
	{[]string{"compute", "routers"}, []string{"router", "instance"}},
	{[]string{"compute", "routes"}, []string{"network", "router"}},
	// A VM becomes an address's and a disk's user.
	{[]string{"compute", "addresses", "describe"}, []string{"address", "instance"}},
	{[]string{"compute", "firewall-rules", "describe"}, []string{"firewall"}},
	{[]string{"compute", "disks", "describe"}, []string{"disk", "instance"}},
	{[]string{"secrets", "describe"}, []string{"escrow", "iam"}},
	{[]string{"secrets", "list"}, []string{"escrow"}},
	// A finished operation never changes; see doneOperation.
	{[]string{"compute", "operations", "describe"}, []string{"operation"}},
}

func stableReadKinds(arguments []string) []string {
	for _, r := range stableReads {
		if len(arguments) >= len(r.prefix) && slices.Equal(arguments[:len(r.prefix)], r.prefix) {
			return r.kinds
		}
	}
	return nil
}

// doneOperation reports whether a compute operation description is final.
// Only a finished operation may be reused; one still running is polled.
func doneOperation(stdout []byte) bool {
	var operation struct {
		Status string `json:"status"`
	}
	return json.Unmarshal(stdout, &operation) == nil && operation.Status == "DONE"
}

func (client *ReadClient) run(ctx context.Context, source string, arguments []string) ([]byte, error) {
	kinds, window := stableReadKinds(arguments), time.Duration(0)
	if kinds == nil {
		window = readDedupWindow
	}
	operation := slices.Equal(kinds, []string{"operation"})
	result, err := client.reusedReadFor(ctx, "run", arguments, kinds, window, func() (runner.Result, error) {
		return client.boundary.Run(ctx, runner.Request{
			Executable: client.executable, Arguments: append([]string(nil), arguments...),
			Environment: append([]runner.EnvironmentVariable(nil), client.environment...),
			Timeout:     client.commandTimeout, StdoutLimitBytes: readStdoutLimit, StderrLimitBytes: readStderrLimit,
		})
	})
	if operation && err == nil && !doneOperation(result.Stdout) {
		client.forgetRead("run", arguments)
	}
	if err != nil {
		failure := &ReadError{kind: ReadFailureProcess, source: source}
		var processErr *processFailure
		if errors.As(err, &processErr) {
			failure.processReason = processErr.Error()
		}
		return nil, failure
	}
	if result.Stderr.String() != "" {
		return nil, &ReadError{kind: ReadFailureProcess, source: source}
	}
	return append([]byte(nil), result.Stdout...), nil
}

type commandContext struct{ account, project, projectNumber, region, zone string }

func globalArguments(ctx commandContext, group ...string) []string {
	args := append([]string(nil), group...)
	// IAM v2 can charge the shared gcloud credential project even with
	// --project set. Match the embedded SDK's explicit quota project.
	if len(group) >= 2 && group[0] == "iam" && group[1] == "policies" {
		args = append(args, "--billing-project="+ctx.project)
	}
	return append(args, "--account="+ctx.account, "--project="+ctx.project, "--quiet", "--verbosity=error")
}

func validateRequiredAPIs(values []string) ([]string, error) {
	if len(values) == 0 {
		return nil, &ReadError{kind: ReadFailureInvalid, source: "required APIs"}
	}
	result := append([]string(nil), values...)
	sort.Strings(result)
	for index, value := range result {
		if !servicePattern.MatchString(value) || (index > 0 && value == result[index-1]) {
			return nil, &ReadError{kind: ReadFailureInvalid, source: "required APIs"}
		}
	}
	return result, nil
}

func sourceError(source string, err error) error {
	if err == nil {
		return nil
	}
	return &ReadError{kind: ReadFailureSchema, source: source}
}

func normalizeComputeLocation(value, project, collection string) (string, bool) {
	parts := strings.Split(strings.TrimSuffix(value, "/"), "/")
	if len(parts) < 4 {
		return "", false
	}
	name := parts[len(parts)-1]
	projectScopes := 0
	for index, part := range parts {
		if part != "projects" {
			continue
		}
		if index+3 >= len(parts) || parts[index+1] != project || parts[index+2] != collection || parts[index+3] != name || index+4 != len(parts) {
			return "", false
		}
		projectScopes++
	}
	return name, projectScopes == 1
}

func normalizedProviderID(project string, kind observation.ResourceKind, location, name string) string {
	return fmt.Sprintf("projects/%s/%s/%s/%s", project, location, kind, name)
}
