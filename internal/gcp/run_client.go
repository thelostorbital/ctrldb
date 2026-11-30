// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"errors"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/runner"
)

const (
	runCommandTimeout = 5 * time.Minute
	runStdoutLimit    = 4 << 20
	runStderrLimit    = 64 << 10
	// RunJobsV2Endpoint is the only Cloud Run Jobs execution API host the
	// Scheduler target may name (V-084).
	RunJobsV2Endpoint = bootstrap.WipeRunJobsV2Endpoint
	// CloudPlatformOAuthScope is the explicit OAuth scope minted for the wipe
	// service account when Scheduler invokes the job (V-084).
	CloudPlatformOAuthScope = bootstrap.WipeOAuthScope
)

var (
	ErrRunRejected = errors.New("gcp run request rejected")

	runProjectPattern       = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	runRegionPattern        = regexp.MustCompile(`^[a-z]+(?:-[a-z]+)+[0-9]+$`)
	runZonePattern          = regexp.MustCompile(`^[a-z]+(?:-[a-z]+)+[0-9]+-[a-z]$`)
	runSHA256Pattern        = regexp.MustCompile(`^[0-9a-f]{64}$`)
	computeNumericIDPattern = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
	runOperationIDPattern   = regexp.MustCompile(`^op-[0-9a-f]{16}$`)
	runStepIDPattern        = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
	runProviderUIDPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	// runJobNamePattern is the documented Cloud Run job name constraint: a
	// lowercase RFC 1035 label of at most 63 characters.
	runJobNamePattern = regexp.MustCompile(`^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	// schedulerJobNamePattern is the documented Scheduler job ID constraint:
	// letters, digits, hyphens, and underscores, at most 500 characters.
	schedulerJobNamePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,500}$`)
	serviceAccountPattern   = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]@[a-z][a-z0-9-]{4,28}[a-z0-9]\.iam\.gserviceaccount\.com$`)
	// imageDigestPattern accepts only an immutable Artifact Registry reference
	// pinned by SHA-256 digest. A floating tag cannot match.
	imageDigestPattern = regexp.MustCompile(`^[a-z0-9-]+-docker\.pkg\.dev/[a-z][a-z0-9-]{4,28}[a-z0-9]/[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?/[a-z0-9](?:[a-z0-9._/-]*[a-z0-9])?@sha256:[0-9a-f]{64}$`)
)

type RunFailureKind string

const (
	RunFailureInvalid       RunFailureKind = "invalid"
	RunFailureUnauthorized  RunFailureKind = "unauthorized"
	RunFailureProcess       RunFailureKind = "process"
	RunFailureSchema        RunFailureKind = "schema"
	RunFailureAbsent        RunFailureKind = "absent"
	RunFailureDrift         RunFailureKind = "drift"
	RunFailureUnsealed      RunFailureKind = "unsealed"
	RunFailureUnsupported   RunFailureKind = "unsupported"
	RunFailureVerification  RunFailureKind = "verification"
	RunFailureCrossProject  RunFailureKind = "cross-project"
	RunFailureInventoryRead RunFailureKind = "inventory"
)

// RunError is the only error type the Run/Scheduler adapter returns. Source
// names the closed operation, never provider output.
type RunError struct {
	kind     RunFailureKind
	source   string
	mutation domain.MutationObservation
}

func (failure *RunError) Error() string {
	if failure == nil || failure.source == "" {
		return "gcp run operation failed"
	}
	return "gcp run operation failed: " + failure.source + " (" + string(failure.kind) + ")"
}

func (failure *RunError) Unwrap() error { return ErrRunRejected }
func (failure *RunError) Kind() RunFailureKind {
	if failure == nil {
		return ""
	}
	return failure.kind
}

// Mutation reports the conservative provider-mutation classification. Read
// and admission failures are not-occurred; an interrupted write is unknown;
// a successful write whose post-verification fails is occurred.
func (failure *RunError) Mutation() domain.MutationObservation {
	if failure == nil || failure.mutation == "" {
		return domain.MutationNotOccurred
	}
	return failure.mutation
}

func runError(kind RunFailureKind, source string) error {
	return &RunError{kind: kind, source: source, mutation: domain.MutationNotOccurred}
}

func runMutationError(err error, fallbackKind RunFailureKind, fallbackSource string, mutation domain.MutationObservation) error {
	var failure *RunError
	if errors.As(err, &failure) {
		return &RunError{kind: failure.kind, source: failure.source, mutation: mutation}
	}
	return &RunError{kind: fallbackKind, source: fallbackSource, mutation: mutation}
}

// RunClientOptions mirrors ReadClientOptions. The adapter is pinned to one
// account and one project at construction; no operation may name another.
type RunClientOptions struct {
	// GoogleMetadataIdentity selects official Go clients acting as the
	// workload's attached service account (the Cloud Run wipe job). It
	// requires no gcloud executable; SDK-only operations are refused.
	GoogleMetadataIdentity bool
	// GoogleCredentialsFile selects official Go clients acting through the
	// explicit ADC file (the bootstrap). An empty path keeps the SDK command,
	// selected before dispatch and never on failure.
	GoogleCredentialsFile string
	GcloudPath            string
	SearchPath            string
	Home                  string
	CloudSDKConfig        string
	Locale                string
	Account               string
	Project               string
	CommandTimeout        time.Duration
	Clock                 func() time.Time
}

// RunClient exposes typed T7 operations and a blocked wipe deletion boundary.
// It has no generic command method or name-only wipe deletion capability.
type RunClient struct {
	googleIdentity *googleIdentityReader
	boundary       runner.Runner
	executable     string
	environment    []runner.EnvironmentVariable
	account        string
	project        string
	commandTimeout time.Duration
	clock          func() time.Time
}

// NewRunClient seals gcloud exactly like NewReadClient and additionally binds
// the explicit account and project every argv must carry.
func NewRunClient(options RunClientOptions) (*RunClient, error) {
	if options.CommandTimeout <= 0 || options.CommandTimeout > runCommandTimeout || options.Clock == nil {
		return nil, runError(RunFailureInvalid, "client options")
	}
	if !options.GoogleMetadataIdentity && options.Locale != "C.UTF-8" && options.Locale != "en_US.UTF-8" {
		return nil, runError(RunFailureInvalid, "client options")
	}
	if !accountPattern.MatchString(options.Account) || !runProjectPattern.MatchString(options.Project) {
		return nil, runError(RunFailureInvalid, "client identity")
	}
	if options.GoogleMetadataIdentity {
		if options.GcloudPath != "" || options.GoogleCredentialsFile != "" {
			return nil, runError(RunFailureInvalid, "client options")
		}
		return &RunClient{
			googleIdentity: newGoogleMetadataIdentityReader(),
			account:        options.Account, project: options.Project,
			commandTimeout: options.CommandTimeout, clock: options.Clock,
		}, nil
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
		return nil, runError(RunFailureInvalid, "process boundary")
	}
	var identity *googleIdentityReader
	if options.GoogleCredentialsFile != "" {
		if !filepath.IsAbs(options.GoogleCredentialsFile) {
			return nil, runError(RunFailureInvalid, "Google credentials selection")
		}
		identity = newGoogleIdentityReader(options.GoogleCredentialsFile)
	}
	return &RunClient{
		googleIdentity: identity,
		boundary:       boundary, executable: options.GcloudPath,
		environment: append([]runner.EnvironmentVariable(nil), environment...),
		account:     options.Account, project: options.Project,
		commandTimeout: options.CommandTimeout, clock: options.Clock,
	}, nil
}

// Account returns the explicit account every argv carries.
func (client *RunClient) Account() string { return client.account }

// Project returns the explicit project every argv carries.
func (client *RunClient) Project() string { return client.project }

// authorizeVerifiedClaim derives every mutable adapter input from the sealed
// envelope and provider-verified durable claim. Lifecycle composition code
// cannot restate a resource, hash, attempt, or permission window.
func (client *RunClient) authorizeVerifiedClaim(claim control.VerifiedPhaseClaim, envelope control.BootstrapEnvelopeV2) (RunMutationAuthorization, bootstrap.StepIntent, []bootstrap.DesiredResource, error) {
	if client == nil {
		return RunMutationAuthorization{}, bootstrap.StepIntent{}, nil, runError(RunFailureInvalid, "verified claim")
	}
	execution, err := bindVerifiedClaim(claim, envelope, client.account)
	if err != nil || execution.intent.Kind != bootstrap.IntentNightlyWipe {
		return RunMutationAuthorization{}, bootstrap.StepIntent{}, nil, runError(RunFailureUnauthorized, "verified claim")
	}
	authorization := RunMutationAuthorization{
		PlanDocumentSHA256: claim.Record.PlanDocumentSHA256, PlanV1Hash: claim.Record.PlanV1Hash,
		EnvelopeBindingSHA256: claim.Record.EnvelopeBindingSHA256, OperationID: claim.Record.OperationID,
		StepID: claim.Record.StepID, Attempt: claim.Record.Attempt, ClaimGeneration: uint64(claim.Ref.Descriptor.Generation),
		ExecutingIdentity: claim.Record.ExecutingIdentity, ObservationRevision: claim.Record.ObservationRevision,
		ObservedAt: claim.Record.ObservedAt, ValidUntil: execution.validUntil, Now: client.clock().UTC(),
	}
	if err := client.authorize(authorization, execution.intent, execution.resources,
		bootstrap.ResourceRunJob, bootstrap.ResourceSchedulerJob); err != nil {
		return RunMutationAuthorization{}, bootstrap.StepIntent{}, nil, err
	}
	return authorization, execution.intent, execution.resources, nil
}

// RunMutationAuthorization carries the uniform board fields. The adapter
// validates only its own value; the central gateway (M1-09) produces it.
type RunMutationAuthorization struct {
	PlanDocumentSHA256    string
	PlanV1Hash            string
	EnvelopeBindingSHA256 string
	OperationID           string
	StepID                string
	Attempt               uint32
	ClaimGeneration       uint64
	ExecutingIdentity     domain.ExecutionIdentity
	ObservationRevision   string
	ObservedAt            time.Time
	ValidUntil            time.Time
	Now                   time.Time
}

func (client *RunClient) authorize(authorization RunMutationAuthorization, intent bootstrap.StepIntent, resources []bootstrap.DesiredResource, kinds ...bootstrap.ResourceKind) error {
	if err := validateRunIntent(intent); err != nil {
		return err
	}
	for _, value := range []string{authorization.PlanDocumentSHA256, authorization.PlanV1Hash, authorization.EnvelopeBindingSHA256, authorization.ObservationRevision} {
		if !runSHA256Pattern.MatchString(value) {
			return runError(RunFailureUnauthorized, "authorization hashes")
		}
	}
	if !runOperationIDPattern.MatchString(authorization.OperationID) || !runStepIDPattern.MatchString(authorization.StepID) ||
		authorization.Attempt == 0 || authorization.Attempt > intent.Retry.MaxAttempts || authorization.ClaimGeneration == 0 || !authorization.ExecutingIdentity.Valid() {
		return runError(RunFailureUnauthorized, "authorization claim")
	}
	for _, value := range []time.Time{authorization.ObservedAt, authorization.ValidUntil, authorization.Now} {
		if value.IsZero() {
			return runError(RunFailureUnauthorized, "authorization window")
		}
		if _, offset := value.Zone(); offset != 0 {
			return runError(RunFailureUnauthorized, "authorization window")
		}
	}
	if !authorization.ValidUntil.After(authorization.ObservedAt) ||
		authorization.ValidUntil.Sub(authorization.ObservedAt) > isolation.MaxPreMutationProofLifetime ||
		authorization.Now.Before(authorization.ObservedAt) || !authorization.Now.Before(authorization.ValidUntil) {
		return runError(RunFailureUnauthorized, "authorization freshness")
	}
	if err := client.revalidateAuthorization(authorization); err != nil {
		return err
	}
	if intent.StepID != authorization.StepID ||
		intent.EnvelopeBindingSHA256 != authorization.EnvelopeBindingSHA256 || intent.ExecutingIdentity != authorization.ExecutingIdentity {
		return runError(RunFailureUnauthorized, "intent binding")
	}
	if len(resources) != len(kinds) {
		return runError(RunFailureUnauthorized, "desired resources")
	}
	for index, resource := range resources {
		if resource.Kind != kinds[index] || resource.Project != client.project || resource.Permanence != bootstrap.PermanentSingleton ||
			!runSHA256Pattern.MatchString(resource.DesiredStateFingerprint) || !containsString(intent.ResourceIDs, resource.ID) {
			return runError(RunFailureUnauthorized, "desired resource "+string(kinds[index]))
		}
	}
	return nil
}

func validateRunIntent(intent bootstrap.StepIntent) error {
	if intent.Kind != bootstrap.IntentNightlyWipe || intent.StepID != "t7-nightly-wipe" ||
		intent.ExecutingIdentity != domain.IdentityHuman ||
		!equalStrings(intent.ResourceIDs, []string{"test-wipe-job", "test-wipe-scheduler"}) ||
		!equalStrings(intent.Dependencies, []string{"t6-control-prefix"}) ||
		intent.Retry.MaxAttempts != 3 || intent.Retry.InitialBackoffSeconds != 5 || intent.Retry.MaxBackoffSeconds != 30 ||
		intent.TimeoutSeconds != 180 || !intent.CancelSafe || intent.PointOfNoReturn != bootstrap.PONRReversible || intent.Transition != nil {
		return runError(RunFailureUnauthorized, "intent contract")
	}
	if !runSHA256Pattern.MatchString(intent.EnvelopeBindingSHA256) {
		return runError(RunFailureUnauthorized, "intent binding")
	}
	return nil
}

func (client *RunClient) revalidateAuthorization(authorization RunMutationAuthorization) error {
	now := client.clock()
	if now.IsZero() {
		return runError(RunFailureUnauthorized, "authorization clock")
	}
	if _, offset := now.Zone(); offset != 0 || now.Before(authorization.Now) ||
		now.Before(authorization.ObservedAt) || !now.Before(authorization.ValidUntil) {
		return runError(RunFailureUnauthorized, "authorization freshness")
	}
	return nil
}

func (client *RunClient) run(ctx context.Context, source string, arguments []string) ([]byte, error) {
	if client == nil || ctx == nil {
		return nil, runError(RunFailureInvalid, source)
	}
	// Selected Go credentials never reach the SDK, not even on failure.
	if client.googleIdentity != nil || client.boundary == nil {
		return nil, runError(RunFailureInvalid, source)
	}
	result, err := client.boundary.Run(ctx, runner.Request{
		Executable: client.executable, Arguments: append([]string(nil), arguments...),
		Environment: append([]runner.EnvironmentVariable(nil), client.environment...),
		Timeout:     client.commandTimeout, StdoutLimitBytes: runStdoutLimit, StderrLimitBytes: runStderrLimit,
	})
	if err != nil {
		return nil, runError(RunFailureProcess, source)
	}
	if result.Stderr.String() != "" {
		return nil, runError(RunFailureProcess, source)
	}
	return append([]byte(nil), result.Stdout...), nil
}

// googleRun runs one official-client operation under the command timeout and
// reports any failure as a process failure of the closed source, as the SDK
// command's failure was.
func (client *RunClient) googleRun(ctx context.Context, source string, op func(context.Context, googleIdentityTarget) ([]byte, error)) ([]byte, error) {
	if client == nil || client.googleIdentity == nil || ctx == nil || client.commandTimeout <= 0 || client.commandTimeout > runCommandTimeout {
		return nil, runError(RunFailureInvalid, source)
	}
	bounded, cancel := context.WithTimeout(ctx, client.commandTimeout)
	defer cancel()
	raw, err := op(bounded, googleIdentityTarget{Account: client.account, Project: client.project})
	if err != nil || bounded.Err() != nil {
		return nil, runError(RunFailureProcess, source)
	}
	return raw, nil
}

// arguments appends the fixed identity flags every argv carries and the exact
// strict JSON projection the caller parses.
func (client *RunClient) arguments(format string, group ...string) []string {
	args := append([]string(nil), group...)
	return append(args, "--account="+client.account, "--project="+client.project, "--quiet", "--verbosity=error", "--format="+format)
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func validArgvValue(value string) bool {
	if value == "" || strings.TrimSpace(value) != value {
		return false
	}
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return false
		}
	}
	return true
}

func validComputeNumericID(value string) bool {
	if !computeNumericIDPattern.MatchString(value) {
		return false
	}
	_, err := strconv.ParseUint(value, 10, 64)
	return err == nil
}
