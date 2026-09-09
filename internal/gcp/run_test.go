// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/isolation/cleanup"
)

const (
	runTestProject = "example-project"
	runTestRegion  = "us-central1"
	runTestAccount = "operator@example.invalid"
	runTestJob     = "ctrldb-test-wipe"
	runTestSched   = "ctrldb-test-wipe-schedule"
	runTestSA      = "ctrldb-test-wipe@example-project.iam.gserviceaccount.com"
	runTestImage   = "us-docker.pkg.dev/example-project/ctrldb/ctrldb-wipe@sha256:" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

var runTestNow = time.Date(2026, 9, 9, 20, 0, 0, 0, time.UTC)

func runTestClock() time.Time { return runTestNow }

// scriptedHelperResponse serves a response file named after the positional
// argv from CLOUDSDK_CONFIG/responses. A sibling ".exit" file sets the exit
// status. Tests in this package prepare those files; read scenarios never do.
func scriptedHelperResponse(args []string) (string, int, bool) {
	plain := make([]string, 0, len(args))
	for _, arg := range args {
		if strings.HasPrefix(arg, "--") {
			continue
		}
		plain = append(plain, strings.ReplaceAll(arg, "/", "_"))
	}
	base := filepath.Join(os.Getenv("CLOUDSDK_CONFIG"), "responses", strings.Join(plain, "_"))
	output, err := os.ReadFile(base)
	if err != nil {
		return "", 0, false
	}
	exitCode := 0
	if raw, err := os.ReadFile(base + ".exit"); err == nil {
		exitCode, _ = strconv.Atoi(strings.TrimSpace(string(raw)))
	}
	return string(output), exitCode, true
}

func testRunClient(t *testing.T) (*RunClient, string) {
	t.Helper()
	executable := readHelperExecutable(t)
	sdkConfig := filepath.Join(t.TempDir(), "run-adapter")
	if err := os.MkdirAll(filepath.Join(sdkConfig, "responses"), 0o700); err != nil {
		t.Fatalf("create SDK config fixture: %v", err)
	}
	client, err := NewRunClient(RunClientOptions{
		GcloudPath: executable, SearchPath: "/usr/bin:/bin", Home: t.TempDir(), CloudSDKConfig: sdkConfig,
		Locale: "C.UTF-8", Account: runTestAccount, Project: runTestProject, CommandTimeout: 5 * time.Second, Clock: runTestClock,
	})
	if err != nil {
		t.Fatalf("NewRunClient() error = %v", err)
	}
	return client, sdkConfig
}

func scriptResponse(t *testing.T, sdkConfig, key, output string, exitCode int) {
	t.Helper()
	path := filepath.Join(sdkConfig, "responses", key)
	if err := os.WriteFile(path, []byte(output), 0o600); err != nil {
		t.Fatalf("write response %s: %v", key, err)
	}
	if exitCode != 0 {
		if err := os.WriteFile(path+".exit", []byte(strconv.Itoa(exitCode)), 0o600); err != nil {
			t.Fatalf("write exit %s: %v", key, err)
		}
	}
}

func commandLog(t *testing.T, sdkConfig string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(sdkConfig, "commands.log"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatalf("read command log: %v", err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func validAuthorization() RunMutationAuthorization {
	return RunMutationAuthorization{
		PlanDocumentSHA256: strings.Repeat("a", 64), PlanV1Hash: strings.Repeat("b", 64), EnvelopeBindingSHA256: strings.Repeat("c", 64),
		OperationID: "op-0123456789abcdef", StepID: "t7-nightly-wipe", Attempt: 1, ClaimGeneration: 4,
		ExecutingIdentity: domain.IdentityHuman, ObservationRevision: strings.Repeat("d", 64),
		ObservedAt: runTestNow.Add(-time.Minute), ValidUntil: runTestNow.Add(2 * time.Minute), Now: runTestNow,
	}
}

func validIntent() bootstrap.StepIntent {
	return bootstrap.StepIntent{
		StepID: "t7-nightly-wipe", Kind: bootstrap.IntentNightlyWipe, EnvelopeBindingSHA256: strings.Repeat("c", 64),
		ExecutingIdentity: domain.IdentityHuman, ResourceIDs: []string{"test-wipe-job", "test-wipe-scheduler"},
	}
}

func desiredResources() []bootstrap.DesiredResource {
	jobProvider := "projects/example-project/regions/us-central1/run.job/ctrldb-test-wipe"
	return []bootstrap.DesiredResource{
		{ID: "test-wipe-job", Kind: bootstrap.ResourceRunJob, Name: runTestJob, Project: runTestProject, Location: runTestRegion,
			ProviderID: jobProvider, Permanence: bootstrap.PermanentSingleton, DesiredStateFingerprint: strings.Repeat("e", 64)},
		{ID: "test-wipe-scheduler", Kind: bootstrap.ResourceSchedulerJob, Name: runTestSched, Project: runTestProject, Location: runTestRegion,
			ProviderID: "projects/example-project/locations/us-central1/jobs/ctrldb-test-wipe-schedule", ParentProviderID: jobProvider,
			Permanence: bootstrap.PermanentSingleton, DesiredStateFingerprint: strings.Repeat("f", 64)},
	}
}

func validJobSpec() RunJobSpec {
	return RunJobSpec{
		Name: runTestJob, Region: runTestRegion, ImageDigest: runTestImage, ServiceAccount: runTestSA,
		Args:        []string{"--mode=test-wipe", "--project=example-project", "--max-lifetime=6h"},
		TaskTimeout: 3 * time.Minute, CPU: "1", Memory: "512Mi",
	}
}

func validSchedulerSpec() SchedulerJobSpec {
	return SchedulerJobSpec{Name: runTestSched, Region: runTestRegion, TargetJob: runTestJob, ServiceAccount: runTestSA, AttemptDeadline: 5 * time.Minute}
}

func jobJSON(image string, args []string, generation, observed int64) string {
	quoted := make([]string, len(args))
	for index, arg := range args {
		quoted[index] = strconv.Quote(arg)
	}
	return `{"metadata":{"name":"ctrldb-test-wipe","generation":` + strconv.FormatInt(generation, 10) + `},"spec":{"template":{"spec":{"template":{"spec":{"containers":[{"image":"` + image +
		`","command":["/ctrldb-wipe"],"args":[` + strings.Join(quoted, ",") + `]}],"maxRetries":0,"serviceAccountName":"` + runTestSA +
		`","timeoutSeconds":180}}}}},"status":{"observedGeneration":` + strconv.FormatInt(observed, 10) + `}}`
}

func schedulerJSON(uri, auth string) string {
	return `{"name":"projects/example-project/locations/us-central1/jobs/ctrldb-test-wipe-schedule","schedule":"0 20 * * *","timeZone":"UTC","attemptDeadline":"300s","state":"ENABLED","httpTarget":{"uri":"` +
		uri + `","httpMethod":"POST",` + auth + `},"retryConfig":{"retryCount":0}}`
}

const schedulerOAuth = `"oauthToken":{"serviceAccountEmail":"` + runTestSA + `","scope":"https://www.googleapis.com/auth/cloud-platform"}`
const schedulerV2URI = "https://run.googleapis.com/v2/projects/example-project/locations/us-central1/jobs/ctrldb-test-wipe:run"

func TestNewRunClientRejectsIncompleteIdentity(t *testing.T) {
	executable := readHelperExecutable(t)
	base := RunClientOptions{GcloudPath: executable, SearchPath: "/usr/bin:/bin", Home: t.TempDir(), CloudSDKConfig: t.TempDir(),
		Locale: "C.UTF-8", Account: runTestAccount, Project: runTestProject, CommandTimeout: time.Second, Clock: runTestClock}
	for name, mutate := range map[string]func(*RunClientOptions){
		"missing account":   func(options *RunClientOptions) { options.Account = "" },
		"missing project":   func(options *RunClientOptions) { options.Project = "" },
		"malformed project": func(options *RunClientOptions) { options.Project = "Example Project" },
		"missing clock":     func(options *RunClientOptions) { options.Clock = nil },
		"long timeout":      func(options *RunClientOptions) { options.CommandTimeout = time.Hour },
		"locale":            func(options *RunClientOptions) { options.Locale = "fr_FR" },
		"shell executable":  func(options *RunClientOptions) { options.GcloudPath = "/bin/sh" },
	} {
		options := base
		mutate(&options)
		if _, err := NewRunClient(options); !errors.Is(err, ErrRunRejected) {
			t.Fatalf("%s: NewRunClient() error = %v", name, err)
		}
	}
}

func TestRunJobCreateRendersFixedForegroundArgvAndVerifies(t *testing.T) {
	client, sdkConfig := testRunClient(t)
	spec := validJobSpec()
	scriptResponse(t, sdkConfig, "run_jobs_create_ctrldb-test-wipe", jobJSON(runTestImage, spec.Args, 1, 1), 0)
	observed, err := client.CreateJob(context.Background(), validAuthorization(), validIntent(), desiredResources()[0], spec)
	if err != nil || !observed.Matches || observed.ImageDigest != runTestImage {
		t.Fatalf("CreateJob() = %+v, %v", observed, err)
	}
	commands := commandLog(t, sdkConfig)
	want := "run jobs create ctrldb-test-wipe --region=us-central1 --image=" + runTestImage + " --service-account=" + runTestSA +
		" --command=/ctrldb-wipe --args=--mode=test-wipe,--project=example-project,--max-lifetime=6h --tasks=1 --parallelism=1 --max-retries=0 --task-timeout=180s --cpu=1 --memory=512Mi" +
		" --account=" + runTestAccount + " --project=" + runTestProject + " --quiet --verbosity=error --format=" + runJobFormat
	if len(commands) != 1 || commands[0] != want {
		t.Fatalf("argv = %q\nwant %q", commands, want)
	}
	for _, forbidden := range []string{"--execute-now", "--wait", "--async", ":latest"} {
		if strings.Contains(commands[0], forbidden) {
			t.Fatalf("argv must not contain %q", forbidden)
		}
	}
}

func TestRunJobVerificationFailsOnDriftOrIncompleteReconciliation(t *testing.T) {
	spec := validJobSpec()
	for name, response := range map[string]string{
		"different image":     jobJSON("us-docker.pkg.dev/example-project/ctrldb/ctrldb-wipe@sha256:"+strings.Repeat("9", 64), spec.Args, 1, 1),
		"different args":      jobJSON(runTestImage, []string{"--mode=test-wipe"}, 1, 1),
		"unreconciled":        jobJSON(runTestImage, spec.Args, 2, 1),
		"floating tag stored": jobJSON("us-docker.pkg.dev/example-project/ctrldb/ctrldb-wipe:latest", spec.Args, 1, 1),
	} {
		client, sdkConfig := testRunClient(t)
		scriptResponse(t, sdkConfig, "run_jobs_update_ctrldb-test-wipe", response, 0)
		_, err := client.UpdateJob(context.Background(), validAuthorization(), validIntent(), desiredResources()[0], spec)
		var failure *RunError
		if !errors.As(err, &failure) || failure.Kind() != RunFailureVerification {
			t.Fatalf("%s: UpdateJob() error = %v", name, err)
		}
	}
	client, sdkConfig := testRunClient(t)
	scriptResponse(t, sdkConfig, "run_jobs_describe_ctrldb-test-wipe", `{"metadata":{"name":"ctrldb-test-wipe","generation":1},"unexpected":true}`, 0)
	if _, err := client.DescribeJob(context.Background(), validAuthorization(), validIntent(), desiredResources()[0], spec); err == nil {
		t.Fatal("unknown provider field must fail closed")
	}
}

func TestRunJobDescribeReportsAbsenceWithoutGuessing(t *testing.T) {
	client, sdkConfig := testRunClient(t)
	scriptResponse(t, sdkConfig, "run_jobs_describe_ctrldb-test-wipe", "", 1)
	_, err := client.DescribeJob(context.Background(), validAuthorization(), validIntent(), desiredResources()[0], validJobSpec())
	var failure *RunError
	if !errors.As(err, &failure) || failure.Kind() != RunFailureAbsent {
		t.Fatalf("DescribeJob() error = %v", err)
	}
}

func TestRunJobSpecRejectsFloatingTagsAndInvalidNames(t *testing.T) {
	client, sdkConfig := testRunClient(t)
	tests := map[string]struct {
		mutate func(*RunJobSpec)
		kind   RunFailureKind
	}{
		"floating tag": {func(spec *RunJobSpec) {
			spec.ImageDigest = "us-docker.pkg.dev/example-project/ctrldb/ctrldb-wipe:latest"
		}, RunFailureInvalid},
		"short digest": {func(spec *RunJobSpec) {
			spec.ImageDigest = "us-docker.pkg.dev/example-project/ctrldb/ctrldb-wipe@sha256:abc"
		}, RunFailureInvalid},
		"docker hub": {func(spec *RunJobSpec) {
			spec.ImageDigest = "docker.io/library/busybox@sha256:" + strings.Repeat("0", 64)
		}, RunFailureInvalid},
		"uppercase name":    {func(spec *RunJobSpec) { spec.Name = "Ctrldb-Test-Wipe" }, RunFailureInvalid},
		"trailing hyphen":   {func(spec *RunJobSpec) { spec.Name = "ctrldb-test-wipe-" }, RunFailureInvalid},
		"64 character name": {func(spec *RunJobSpec) { spec.Name = "a" + strings.Repeat("b", 63) }, RunFailureInvalid},
		"cross-project account": {func(spec *RunJobSpec) {
			spec.ServiceAccount = "ctrldb-test-wipe@foreign-project-42.iam.gserviceaccount.com"
		}, RunFailureCrossProject},
		"empty args":              {func(spec *RunJobSpec) { spec.Args = nil }, RunFailureInvalid},
		"comma in args":           {func(spec *RunJobSpec) { spec.Args = []string{"--a=1,2"} }, RunFailureInvalid},
		"control char in args":    {func(spec *RunJobSpec) { spec.Args = []string{"--a=1\n"} }, RunFailureInvalid},
		"timeout too long":        {func(spec *RunJobSpec) { spec.TaskTimeout = time.Hour }, RunFailureInvalid},
		"unsupported cpu":         {func(spec *RunJobSpec) { spec.CPU = "8" }, RunFailureInvalid},
		"region mismatch":         {func(spec *RunJobSpec) { spec.Region = "us-east1" }, RunFailureUnauthorized},
		"name not desired target": {func(spec *RunJobSpec) { spec.Name = "ctrldb-test-other" }, RunFailureUnauthorized},
	}
	for name, test := range tests {
		spec := validJobSpec()
		test.mutate(&spec)
		_, err := client.CreateJob(context.Background(), validAuthorization(), validIntent(), desiredResources()[0], spec)
		var failure *RunError
		if !errors.As(err, &failure) || failure.Kind() != test.kind {
			t.Fatalf("%s: CreateJob() error = %v, want %s", name, err, test.kind)
		}
	}
	if commands := commandLog(t, sdkConfig); len(commands) != 0 {
		t.Fatalf("no process may run for a rejected spec: %v", commands)
	}
}

func TestRunAuthorizationFailsClosedBeforeAnyProcess(t *testing.T) {
	client, sdkConfig := testRunClient(t)
	tests := map[string]func(*RunMutationAuthorization, *bootstrap.StepIntent, []bootstrap.DesiredResource){
		"missing plan hash": func(a *RunMutationAuthorization, _ *bootstrap.StepIntent, _ []bootstrap.DesiredResource) {
			a.PlanDocumentSHA256 = ""
		},
		"zero attempt": func(a *RunMutationAuthorization, _ *bootstrap.StepIntent, _ []bootstrap.DesiredResource) {
			a.Attempt = 0
		},
		"zero claim": func(a *RunMutationAuthorization, _ *bootstrap.StepIntent, _ []bootstrap.DesiredResource) {
			a.ClaimGeneration = 0
		},
		"stale window": func(a *RunMutationAuthorization, _ *bootstrap.StepIntent, _ []bootstrap.DesiredResource) {
			a.Now = a.ValidUntil
		},
		"over-long window": func(a *RunMutationAuthorization, _ *bootstrap.StepIntent, _ []bootstrap.DesiredResource) {
			a.ValidUntil = a.ObservedAt.Add(time.Hour)
		},
		"non-utc clock": func(a *RunMutationAuthorization, _ *bootstrap.StepIntent, _ []bootstrap.DesiredResource) {
			a.Now = a.Now.In(time.FixedZone("x", 3600))
		},
		"unknown identity": func(a *RunMutationAuthorization, _ *bootstrap.StepIntent, _ []bootstrap.DesiredResource) {
			a.ExecutingIdentity = "root"
		},
		"identity mismatch": func(_ *RunMutationAuthorization, i *bootstrap.StepIntent, _ []bootstrap.DesiredResource) {
			i.ExecutingIdentity = domain.IdentityTestOperator
		},
		"wrong intent kind": func(_ *RunMutationAuthorization, i *bootstrap.StepIntent, _ []bootstrap.DesiredResource) {
			i.Kind = bootstrap.IntentFirewall
		},
		"step mismatch": func(_ *RunMutationAuthorization, i *bootstrap.StepIntent, _ []bootstrap.DesiredResource) {
			i.StepID = "t4-firewall"
		},
		"envelope mismatch": func(_ *RunMutationAuthorization, i *bootstrap.StepIntent, _ []bootstrap.DesiredResource) {
			i.EnvelopeBindingSHA256 = strings.Repeat("9", 64)
		},
		"resource not listed": func(_ *RunMutationAuthorization, i *bootstrap.StepIntent, _ []bootstrap.DesiredResource) {
			i.ResourceIDs = []string{"test-network"}
		},
		"cross-project": func(_ *RunMutationAuthorization, _ *bootstrap.StepIntent, r []bootstrap.DesiredResource) {
			r[0].Project = "foreign-project-42"
		},
		"disposable job": func(_ *RunMutationAuthorization, _ *bootstrap.StepIntent, r []bootstrap.DesiredResource) {
			r[0].Permanence = bootstrap.DisposableRun
		},
		"wrong kind": func(_ *RunMutationAuthorization, _ *bootstrap.StepIntent, r []bootstrap.DesiredResource) {
			r[0].Kind = bootstrap.ResourceNetwork
		},
	}
	for name, mutate := range tests {
		authorization, intent, resources := validAuthorization(), validIntent(), desiredResources()
		mutate(&authorization, &intent, resources)
		_, err := client.CreateJob(context.Background(), authorization, intent, resources[0], validJobSpec())
		var failure *RunError
		if !errors.As(err, &failure) || failure.Kind() != RunFailureUnauthorized {
			t.Fatalf("%s: CreateJob() error = %v", name, err)
		}
	}
	if commands := commandLog(t, sdkConfig); len(commands) != 0 {
		t.Fatalf("no process may run without authorization: %v", commands)
	}
}

func TestSchedulerCreateUsesOAuthAgainstExactRunJobsV2Endpoint(t *testing.T) {
	client, sdkConfig := testRunClient(t)
	scriptResponse(t, sdkConfig, "scheduler_jobs_create_http_ctrldb-test-wipe-schedule", schedulerJSON(schedulerV2URI, schedulerOAuth), 0)
	observed, err := client.CreateSchedulerJob(context.Background(), validAuthorization(), validIntent(), desiredResources(), validSchedulerSpec())
	if err != nil || !observed.Matches || observed.URI != schedulerV2URI || observed.OAuthAccount != runTestSA {
		t.Fatalf("CreateSchedulerJob() = %+v, %v", observed, err)
	}
	commands := commandLog(t, sdkConfig)
	want := "scheduler jobs create http ctrldb-test-wipe-schedule --location=us-central1 --schedule=0 20 * * * --time-zone=UTC --attempt-deadline=300s --max-retry-attempts=0 --uri=" +
		schedulerV2URI + " --http-method=post --oauth-service-account-email=" + runTestSA + " --oauth-token-scope=" + CloudPlatformOAuthScope +
		" --account=" + runTestAccount + " --project=" + runTestProject + " --quiet --verbosity=error --format=" + schedulerFormat
	if len(commands) != 1 || commands[0] != want {
		t.Fatalf("argv = %q\nwant %q", commands, want)
	}
	if strings.Contains(commands[0], "oidc") || strings.Contains(commands[0], "/v1/") {
		t.Fatalf("argv must not use OIDC or a v1 endpoint: %s", commands[0])
	}
}

func TestSchedulerVerificationRejectsOIDCWrongEndpointOrForeignIdentity(t *testing.T) {
	tests := map[string]struct {
		response string
		kind     RunFailureKind
	}{
		"oidc token":         {schedulerJSON(schedulerV2URI, `"oidcToken":{"serviceAccountEmail":"`+runTestSA+`"}`), RunFailureSchema},
		"v1 endpoint":        {schedulerJSON("https://us-central1-run.googleapis.com/apis/run.googleapis.com/v1/namespaces/example-project/jobs/ctrldb-test-wipe:run", schedulerOAuth), RunFailureVerification},
		"other region":       {schedulerJSON("https://run.googleapis.com/v2/projects/example-project/locations/us-east1/jobs/ctrldb-test-wipe:run", schedulerOAuth), RunFailureVerification},
		"other project":      {schedulerJSON("https://run.googleapis.com/v2/projects/foreign-project-42/locations/us-central1/jobs/ctrldb-test-wipe:run", schedulerOAuth), RunFailureVerification},
		"other job":          {schedulerJSON("https://run.googleapis.com/v2/projects/example-project/locations/us-central1/jobs/ctrldb-reconciler:run", schedulerOAuth), RunFailureVerification},
		"foreign account":    {schedulerJSON(schedulerV2URI, `"oauthToken":{"serviceAccountEmail":"ctrldb-test-wipe@foreign-project-42.iam.gserviceaccount.com","scope":"`+CloudPlatformOAuthScope+`"}`), RunFailureVerification},
		"different schedule": {strings.Replace(schedulerJSON(schedulerV2URI, schedulerOAuth), "0 20 * * *", "*/5 * * * *", 1), RunFailureVerification},
		"paused":             {strings.Replace(schedulerJSON(schedulerV2URI, schedulerOAuth), `"ENABLED"`, `"PAUSED"`, 1), RunFailureVerification},
		"unknown state":      {strings.Replace(schedulerJSON(schedulerV2URI, schedulerOAuth), `"ENABLED"`, `"RUNNING"`, 1), RunFailureSchema},
	}
	for name, test := range tests {
		client, sdkConfig := testRunClient(t)
		scriptResponse(t, sdkConfig, "scheduler_jobs_create_http_ctrldb-test-wipe-schedule", test.response, 0)
		_, err := client.CreateSchedulerJob(context.Background(), validAuthorization(), validIntent(), desiredResources(), validSchedulerSpec())
		var failure *RunError
		if !errors.As(err, &failure) || failure.Kind() != test.kind {
			t.Fatalf("%s: CreateSchedulerJob() error = %v, want %s", name, err, test.kind)
		}
	}
	client, sdkConfig := testRunClient(t)
	spec := validSchedulerSpec()
	spec.ServiceAccount = "ctrldb-test-wipe@foreign-project-42.iam.gserviceaccount.com"
	_, err := client.CreateSchedulerJob(context.Background(), validAuthorization(), validIntent(), desiredResources(), spec)
	var failure *RunError
	if !errors.As(err, &failure) || failure.Kind() != RunFailureCrossProject {
		t.Fatalf("cross-project spec error = %v", err)
	}
	resources := desiredResources()
	resources[1].ParentProviderID = "projects/example-project/regions/us-central1/run.job/ctrldb-reconciler"
	if _, err := client.DescribeSchedulerJob(context.Background(), validAuthorization(), validIntent(), resources, validSchedulerSpec()); !errors.As(err, &failure) || failure.Kind() != RunFailureUnauthorized {
		t.Fatalf("parent mismatch error = %v", err)
	}
	if commands := commandLog(t, sdkConfig); len(commands) != 0 {
		t.Fatalf("no process may run for a rejected scheduler spec: %v", commands)
	}
}

func wipeSelection(t *testing.T, project string) cleanup.Selection {
	t.Helper()
	labels := map[string]string{
		config.LabelManagedBy: config.LabelManagedByValue, config.LabelEnvironment: config.TestEnvironmentLabel,
		config.LabelPurpose: config.TestResourcePurposeLabel, isolation.LabelRunID: "run-0a1b",
	}
	identity := func(kind isolation.ResourceKind, scope isolation.ResourceScope, location, name string) isolation.ResourceIdentity {
		value := isolation.ResourceIdentity{Project: project, Service: isolation.ComputeServiceName, Kind: kind, Scope: scope, Location: location, Name: name}
		key, err := isolation.CanonicalTargetKey(value)
		if err != nil {
			t.Fatalf("CanonicalTargetKey() error = %v", err)
		}
		value.CanonicalKey = key
		return value
	}
	old := runTestNow.Add(-7 * time.Hour)
	inventory := cleanup.Inventory{
		ProjectID: project, Revision: strings.Repeat("1", 64), ObservedAt: runTestNow.Add(-time.Minute), ValidUntil: runTestNow.Add(time.Minute), Exhaustive: true,
		Instances: []cleanup.InstanceObservation{{Identity: identity(isolation.ComputeInstanceKind, isolation.ResourceScopeZone, "us-central1-a", "ctrldb-test-run-0a1b-node"), Labels: labels, CreatedAt: old}},
		Disks: []cleanup.DiskObservation{
			{Identity: identity(isolation.ComputeDiskKind, isolation.ResourceScopeZone, "us-central1-a", "ctrldb-test-run-0a1b-data"), Labels: labels, CreatedAt: old},
			{Identity: identity(isolation.ComputeDiskKind, isolation.ResourceScopeRegion, "us-central1", "ctrldb-test-run-0a1b-regional"), Labels: labels, CreatedAt: old},
		},
	}
	selection, err := cleanup.Select(cleanup.WipePolicy{ProjectID: project, MaxLifetime: 6 * time.Hour}, isolation.InitialCleanupCapabilities(), inventory, nil, runTestNow)
	if err != nil {
		t.Fatalf("Select() error = %v", err)
	}
	return selection
}

func TestWipeDeleterIssuesOnlySealedProjectPinnedDeletions(t *testing.T) {
	client, sdkConfig := testRunClient(t)
	deleter := client.WipeDeleter()
	for _, key := range []string{"compute_instances_delete_ctrldb-test-run-0a1b-node", "compute_disks_delete_ctrldb-test-run-0a1b-data", "compute_disks_delete_ctrldb-test-run-0a1b-regional"} {
		scriptResponse(t, sdkConfig, key, `[]`, 0)
	}
	selection := wipeSelection(t, runTestProject)
	for _, deletion := range selection.Deletions {
		if err := deleter.Delete(context.Background(), deletion); err != nil {
			t.Fatalf("Delete(%s) error = %v", deletion.Identity.Name, err)
		}
	}
	commands := commandLog(t, sdkConfig)
	suffix := " --account=" + runTestAccount + " --project=" + runTestProject + " --quiet --verbosity=error --format=json(name)"
	want := []string{
		"compute instances delete ctrldb-test-run-0a1b-node --zone=us-central1-a --keep-disks=all" + suffix,
		"compute disks delete ctrldb-test-run-0a1b-regional --region=us-central1" + suffix,
		"compute disks delete ctrldb-test-run-0a1b-data --zone=us-central1-a" + suffix,
	}
	if !slices.Equal(commands, want) {
		t.Fatalf("argv = %q\nwant %q", commands, want)
	}

	var failure *RunError
	unsealed := selection.Deletions[0]
	unsealed.Identity.Name = "ctrldb-prod-db-1"
	if err := deleter.Delete(context.Background(), unsealed); !errors.As(err, &failure) || failure.Kind() != RunFailureUnsealed {
		t.Fatalf("modified deletion error = %v", err)
	}
	if err := deleter.Delete(context.Background(), cleanup.Deletion{Capability: isolation.CleanupComputeInstances, Identity: selection.Deletions[0].Identity}); !errors.As(err, &failure) || failure.Kind() != RunFailureUnsealed {
		t.Fatalf("caller-built deletion error = %v", err)
	}
	foreign := wipeSelection(t, "foreign-project-42")
	if err := deleter.Delete(context.Background(), foreign.Deletions[0]); !errors.As(err, &failure) || failure.Kind() != RunFailureCrossProject {
		t.Fatalf("cross-project deletion error = %v", err)
	}
	if commands := commandLog(t, sdkConfig); len(commands) != 3 {
		t.Fatalf("rejected deletions must not run: %v", commands)
	}
}

const (
	wipeInstancesJSON = `[{"name":"ctrldb-test-run-0a1b-node","zone":"https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a","creationTimestamp":"2026-09-09T05:00:00.000-07:00","labels":{"managed-by":"ctrldb","environment":"disposable","purpose":"test","run-id":"run-0a1b"},"disks":[{"source":"https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/disks/ctrldb-test-run-0a1b-node"}]},{"name":"billing-web-1","zone":"https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a","creationTimestamp":"2025-01-01T00:00:00.000Z","labels":{"team":"web"},"disks":[]}]`
	wipeDisksJSON     = `[{"name":"ctrldb-test-run-0a1b-node","zone":"https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a","creationTimestamp":"2026-09-09T05:00:00.000-07:00","labels":{"managed-by":"ctrldb","environment":"disposable","purpose":"test","run-id":"run-0a1b"},"users":["https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/instances/ctrldb-test-run-0a1b-node"]}]`
	wipeFirewallsJSON = `[{"name":"ctrldb-test-iap-ssh","creationTimestamp":"2026-09-01T00:00:00.000Z","description":"ctrldb:permanent"},{"name":"default-allow-internal","creationTimestamp":"2024-01-01T00:00:00.000Z"}]`
)

func scriptInventory(t *testing.T, sdkConfig string) {
	t.Helper()
	scriptResponse(t, sdkConfig, "compute_instances_list", wipeInstancesJSON, 0)
	scriptResponse(t, sdkConfig, "compute_disks_list", wipeDisksJSON, 0)
	scriptResponse(t, sdkConfig, "compute_firewall-rules_list", wipeFirewallsJSON, 0)
	scriptResponse(t, sdkConfig, "compute_snapshots_list", `[{"name":"prod-nightly-1"}]`, 0)
	scriptResponse(t, sdkConfig, "compute_addresses_list", `[]`, 0)
	scriptResponse(t, sdkConfig, "compute_resource-policies_list", `[]`, 0)
}

func TestObserveWipeInventoryIsExhaustiveTypedAndDeterministic(t *testing.T) {
	client, sdkConfig := testRunClient(t)
	scriptInventory(t, sdkConfig)
	first, err := client.ObserveWipeInventory(context.Background())
	if err != nil {
		t.Fatalf("ObserveWipeInventory() error = %v", err)
	}
	second, err := client.ObserveWipeInventory(context.Background())
	if err != nil || first.Revision != second.Revision {
		t.Fatalf("inventory revision changed: %v", err)
	}
	if !first.Exhaustive || first.ProjectID != runTestProject || len(first.Instances) != 2 || len(first.Disks) != 1 || len(first.Firewalls) != 2 || len(first.Unsupported) != 0 {
		t.Fatalf("inventory = %+v", first)
	}
	if got := first.Instances[0].CreatedAt; !got.Equal(time.Date(2026, 9, 9, 12, 0, 0, 0, time.UTC)) || got.Location() != time.UTC {
		t.Fatalf("creation time = %v", got)
	}
	if !slices.Equal(first.Disks[0].AttachedInstances, []string{"ctrldb-test-run-0a1b-node"}) || first.Instances[0].Labels[isolation.LabelRunID] != "run-0a1b" {
		t.Fatalf("attachments/labels = %+v", first.Disks[0])
	}
	if first.ValidUntil.Sub(first.ObservedAt) != cleanup.MaxInventoryLifetime {
		t.Fatalf("window = %v..%v", first.ObservedAt, first.ValidUntil)
	}
	for _, command := range commandLog(t, sdkConfig) {
		if !strings.Contains(command, " list ") || !strings.Contains(command, "--account="+runTestAccount) || !strings.Contains(command, "--project="+runTestProject) {
			t.Fatalf("inventory command is not an explicit read-only list: %s", command)
		}
	}
}

func TestObserveWipeInventoryFailsWholeInventoryOnAnyMissingOrUnsupportedSource(t *testing.T) {
	client, sdkConfig := testRunClient(t)
	scriptInventory(t, sdkConfig)
	scriptResponse(t, sdkConfig, "compute_snapshots_list", `[{"name":"ctrldb-test-run-0a1b-snap"}]`, 0)
	inventory, err := client.ObserveWipeInventory(context.Background())
	if err != nil || len(inventory.Unsupported) != 1 {
		t.Fatalf("unsupported snapshot must be surfaced: %+v, %v", inventory.Unsupported, err)
	}
	if _, err := cleanup.Select(cleanup.WipePolicy{ProjectID: runTestProject, MaxLifetime: 6 * time.Hour}, isolation.InitialCleanupCapabilities(), inventory, nil, runTestNow); !errors.Is(err, cleanup.ErrInventoryRefused) {
		t.Fatalf("selector must refuse an inventory with an unsupported test resource: %v", err)
	}

	for name, mutate := range map[string]func(){
		"missing disks page": func() { scriptResponse(t, sdkConfig, "compute_disks_list", "", 1) },
		"malformed":          func() { scriptResponse(t, sdkConfig, "compute_disks_list", `[{"name":`, 0) },
		"unknown field": func() {
			scriptResponse(t, sdkConfig, "compute_disks_list", `[{"name":"d","zone":"z","creationTimestamp":"2026-09-09T05:00:00.000Z","labels":{},"users":[],"sizeGb":"10"}]`, 0)
		},
		"cross-project zone": func() {
			scriptResponse(t, sdkConfig, "compute_disks_list", `[{"name":"d","zone":"https://compute.googleapis.com/compute/v1/projects/foreign-project-42/zones/us-central1-a","creationTimestamp":"2026-09-09T05:00:00.000Z","labels":{},"users":[]}]`, 0)
		},
		"bad timestamp": func() {
			scriptResponse(t, sdkConfig, "compute_disks_list", `[{"name":"d","zone":"https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a","creationTimestamp":"yesterday","labels":{},"users":[]}]`, 0)
		},
	} {
		client, sdkConfig = testRunClient(t)
		scriptInventory(t, sdkConfig)
		mutate()
		if _, err := client.ObserveWipeInventory(context.Background()); !errors.Is(err, ErrRunRejected) {
			t.Fatalf("%s: ObserveWipeInventory() error = %v", name, err)
		}
	}
}
