// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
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
	runTestJobUID  = "01234567-89ab-cdef-0123-456789abcdef"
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
	path := base
	if _, err := os.Stat(base + ".1"); err == nil {
		countData, _ := os.ReadFile(base + ".count")
		count, _ := strconv.Atoi(strings.TrimSpace(string(countData)))
		count++
		if err := os.WriteFile(base+".count", []byte(strconv.Itoa(count)), 0o600); err != nil {
			return "", 0, false
		}
		path = base + "." + strconv.Itoa(count)
	}
	output, err := os.ReadFile(path)
	if err != nil {
		return "", 0, false
	}
	exitCode := 0
	if raw, err := os.ReadFile(path + ".exit"); err == nil {
		exitCode, _ = strconv.Atoi(strings.TrimSpace(string(raw)))
	}
	return string(output), exitCode, true
}

func scriptResponseSequence(t *testing.T, sdkConfig, key string, outputs ...string) {
	t.Helper()
	for index, output := range outputs {
		scriptResponse(t, sdkConfig, key+"."+strconv.Itoa(index+1), output, 0)
	}
}

func testRunClient(t *testing.T) (*RunClient, string) {
	return testRunClientWithClock(t, runTestClock)
}

func testRunClientWithClock(t *testing.T, clock func() time.Time) (*RunClient, string) {
	t.Helper()
	executable := readHelperExecutable(t)
	sdkConfig := filepath.Join(t.TempDir(), "run-adapter")
	if err := os.MkdirAll(filepath.Join(sdkConfig, "responses"), 0o700); err != nil {
		t.Fatalf("create SDK config fixture: %v", err)
	}
	client, err := NewRunClient(RunClientOptions{
		GcloudPath: executable, SearchPath: "/usr/bin:/bin", Home: t.TempDir(), CloudSDKConfig: sdkConfig,
		Locale: "C.UTF-8", Account: runTestAccount, Project: runTestProject, CommandTimeout: 5 * time.Second, Clock: clock,
	})
	if err != nil {
		t.Fatalf("NewRunClient() error = %v", err)
	}
	return client, sdkConfig
}

func wipeInstanceObservationJSON(providerID string) string {
	return `{"name":"ctrldb-test-run-0a1b-node","id":"` + providerID + `","zone":"https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a","creationTimestamp":"2026-09-09T13:00:00Z","labels":{"managed-by":"ctrldb","environment":"disposable","purpose":"test","run-id":"run-0a1b"},"disks":[]}`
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
		Dependencies: []string{"t6-control-prefix"}, Retry: domain.RetryPolicy{MaxAttempts: 3, InitialBackoffSeconds: 5, MaxBackoffSeconds: 30},
		TimeoutSeconds: 180, CancelSafe: true, PointOfNoReturn: bootstrap.PONRReversible,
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

func validT7Desired() bootstrap.HarnessDesiredState {
	desired := bootstrap.HarnessDesiredState{
		Project: runTestProject, Environment: "disposable-test", Region: runTestRegion,
		ControlBucket: "example-project-ctrldb-state", WipePrincipal: runTestSA,
		WipeRunJob: runTestJob, WipeSchedulerJob: runTestSched, WipeMaxLifetimeSeconds: 6 * 60 * 60,
	}
	desired.NightlyWipe = bootstrap.NightlyWipeDesiredState{
		RunJob: bootstrap.WipeRunJobDesiredState{
			ImageReference: runTestImage, Command: bootstrap.WipeJobCommand,
			Args:      []string{"--mode=test-wipe", "--project=example-project", "--account=" + runTestSA, "--environment=disposable-test", "--control-bucket=example-project-ctrldb-state", "--max-lifetime-seconds=21600"},
			TaskCount: 1, Parallelism: 1, MaxRetries: 0, TaskTimeoutSeconds: 180, CPU: "1", Memory: "512Mi",
		},
		Scheduler: bootstrap.WipeSchedulerDesiredState{
			ScheduleUTC: bootstrap.WipeScheduleUTC, TimeZone: bootstrap.WipeSchedulerTimeZone,
			URI:        bootstrap.WipeRunJobsV2Endpoint + "projects/example-project/locations/us-central1/jobs/ctrldb-test-wipe:run",
			HTTPMethod: bootstrap.WipeSchedulerHTTPMethod, OAuthServiceAccount: runTestSA, OAuthScope: bootstrap.WipeOAuthScope,
			AttemptDeadlineSeconds: 300, RetryCount: 0,
		},
		FirstRun: bootstrap.WipeFirstRunProtocol{
			ExecutionOrder: "after-job-before-scheduler", ResultPrefix: bootstrap.WipeRecordPrefix,
			ResultSchema: bootstrap.WipeRecordSchemaV1, ExpectedRunNumber: 1,
			ExpectedDisposition: bootstrap.WipeFirstRunDisposition, ExpectedDeletionCount: 0,
			RequireTerminalSuccess: true, RequireCreateOnlyResult: true,
		},
		Compensation: bootstrap.WipeCompensationPolicy{
			CreationPolicy: bootstrap.WipeCreatePolicy, AdoptionPolicy: bootstrap.WipeNoAdoptionPolicy,
			UpdatePolicy: bootstrap.WipeNoUpdatePolicy, CreatedResourceBinding: bootstrap.WipeCreatedResourceBinding,
			DeleteOrder: []string{"test-wipe-scheduler", "test-wipe-job"}, AutomaticDeleteEnabled: false,
			DeletePreconditionPolicy: bootstrap.WipeDeletePreconditionPolicy,
			AmbiguousOutcomePolicy:   bootstrap.WipeAmbiguousOutcomePolicy,
		},
	}
	return desired
}

func TestT7DesiredStateTranslatesExactlyToProviderSpecs(t *testing.T) {
	t.Parallel()
	desired := validT7Desired()
	job, err := RunJobSpecFromDesired(desired)
	if err != nil || job.Name != runTestJob || job.Region != runTestRegion || job.ImageDigest != runTestImage ||
		job.ServiceAccount != runTestSA || job.TaskTimeout != 3*time.Minute || job.CPU != "1" || job.Memory != "512Mi" ||
		!slices.Equal(job.Args, desired.NightlyWipe.RunJob.Args) {
		t.Fatalf("RunJobSpecFromDesired() = %#v, %v", job, err)
	}
	scheduler, err := SchedulerJobSpecFromDesired(desired)
	if err != nil || scheduler.Name != runTestSched || scheduler.Region != runTestRegion || scheduler.TargetJob != runTestJob ||
		scheduler.ServiceAccount != runTestSA || scheduler.AttemptDeadline != 5*time.Minute {
		t.Fatalf("SchedulerJobSpecFromDesired() = %#v, %v", scheduler, err)
	}
	desired.NightlyWipe.RunJob.Args[0] = "--mode=foreign"
	if _, err := RunJobSpecFromDesired(desired); !errors.Is(err, ErrRunRejected) {
		t.Fatalf("RunJobSpecFromDesired(tampered) error = %v; want ErrRunRejected", err)
	}
}

func jobJSON(image string, args []string, generation, observed int64) string {
	quoted := make([]string, len(args))
	for index, arg := range args {
		quoted[index] = strconv.Quote(arg)
	}
	return `{"metadata":{"name":"ctrldb-test-wipe","uid":"` + runTestJobUID + `","generation":` + strconv.FormatInt(generation, 10) + `},"spec":{"template":{"spec":{"template":{"spec":{"containers":[{"image":"` + image +
		`","command":["/ctrldb-wipe"],"args":[` + strings.Join(quoted, ",") + `],"resources":{"limits":{"cpu":"1","memory":"512Mi"}}}],"maxRetries":0,"serviceAccountName":"` + runTestSA +
		`","timeoutSeconds":180}},"taskCount":1,"parallelism":1}}},"status":{"observedGeneration":` + strconv.FormatInt(observed, 10) + `}}`
}

func jobIdentityJSON(uid string) string {
	return `[{"metadata":{"name":"` + runTestJob + `","uid":"` + uid + `"}}]`
}

func jobJSONWithUID(uid string, image string, args []string, generation, observed int64) string {
	return strings.Replace(jobJSON(image, args, generation, observed), `"uid":"`+runTestJobUID+`"`, `"uid":"`+uid+`"`, 1)
}

func absentJobObservation() RunJobObservation {
	return sealRunJobObservation(RunJobObservation{Name: runTestJob, Region: runTestRegion, Project: runTestProject})
}

func parsedJobObservation(t *testing.T, client *RunClient, spec RunJobSpec, data string) RunJobObservation {
	t.Helper()
	observed, err := client.parseJob([]byte(data), spec, schemaRunJobDescribe)
	if err != nil {
		t.Fatalf("parse job fixture: %v", err)
	}
	return observed
}

func schedulerJSON(uri, auth string) string {
	return `{"name":"projects/example-project/locations/us-central1/jobs/ctrldb-test-wipe-schedule","schedule":"0 20 * * *","timeZone":"UTC","attemptDeadline":"300s","state":"ENABLED","httpTarget":{"uri":"` +
		uri + `","httpMethod":"POST",` + auth + `},"retryConfig":{"retryCount":0}}`
}

func schedulerIdentityJSON() string {
	return `[{"name":"projects/example-project/locations/us-central1/jobs/ctrldb-test-wipe-schedule"}]`
}

func absentSchedulerObservation() SchedulerJobObservation {
	return sealSchedulerObservation(SchedulerJobObservation{Name: runTestSched, Region: runTestRegion, Project: runTestProject})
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
	scriptResponseSequence(t, sdkConfig, "run_jobs_list", `[]`, jobIdentityJSON(runTestJobUID))
	scriptResponse(t, sdkConfig, "run_jobs_create_ctrldb-test-wipe", `{}`, 0)
	scriptResponse(t, sdkConfig, "run_jobs_describe_ctrldb-test-wipe", jobJSON(runTestImage, spec.Args, 1, 1), 0)
	observed, err := client.CreateJob(context.Background(), validAuthorization(), validIntent(), desiredResources()[0], absentJobObservation(), spec)
	if err != nil || !observed.Matches || observed.ImageDigest != runTestImage {
		t.Fatalf("CreateJob() = %+v, %v", observed, err)
	}
	commands := commandLog(t, sdkConfig)
	list := "run jobs list --region=us-central1 --filter=metadata.name=ctrldb-test-wipe --account=" + runTestAccount + " --project=" + runTestProject +
		" --quiet --verbosity=error --format=" + runJobIdentityFormat
	want := "run jobs create ctrldb-test-wipe --region=us-central1 --image=" + runTestImage + " --service-account=" + runTestSA +
		" --command=/ctrldb-wipe --args=--mode=test-wipe,--project=example-project,--max-lifetime=6h --tasks=1 --parallelism=1 --max-retries=0 --task-timeout=180s --cpu=1 --memory=512Mi" +
		" --account=" + runTestAccount + " --project=" + runTestProject + " --quiet --verbosity=error --format=" + runJobFormat
	describe := "run jobs describe ctrldb-test-wipe --region=us-central1 --account=" + runTestAccount + " --project=" + runTestProject +
		" --quiet --verbosity=error --format=" + runJobFormat
	if !slices.Equal(commands, []string{list, want, list, describe}) {
		t.Fatalf("argv = %q\nwant %q", commands, []string{list, want, list, describe})
	}
	for _, forbidden := range []string{"--execute-now", "--wait", "--async", ":latest"} {
		for _, command := range commands {
			if strings.Contains(command, forbidden) {
				t.Fatalf("argv must not contain %q", forbidden)
			}
		}
	}
}

func TestRunJobVerificationFailsOnDriftOrIncompleteReconciliation(t *testing.T) {
	spec := validJobSpec()
	base := jobJSON(runTestImage, spec.Args, 1, 1)
	for name, response := range map[string]string{
		"different image":     jobJSON("us-docker.pkg.dev/example-project/ctrldb/ctrldb-wipe@sha256:"+strings.Repeat("9", 64), spec.Args, 1, 1),
		"different args":      jobJSON(runTestImage, []string{"--mode=test-wipe"}, 1, 1),
		"unreconciled":        jobJSON(runTestImage, spec.Args, 2, 1),
		"floating tag stored": jobJSON("us-docker.pkg.dev/example-project/ctrldb/ctrldb-wipe:latest", spec.Args, 1, 1),
		"multiple tasks":      strings.Replace(base, `"taskCount":1`, `"taskCount":2`, 1),
		"parallel tasks":      strings.Replace(base, `"parallelism":1`, `"parallelism":2`, 1),
		"different cpu":       strings.Replace(base, `"cpu":"1"`, `"cpu":"2"`, 1),
		"different memory":    strings.Replace(base, `"memory":"512Mi"`, `"memory":"1Gi"`, 1),
	} {
		client, sdkConfig := testRunClient(t)
		scriptResponseSequence(t, sdkConfig, "run_jobs_list", jobIdentityJSON(runTestJobUID), jobIdentityJSON(runTestJobUID))
		scriptResponseSequence(t, sdkConfig, "run_jobs_describe_ctrldb-test-wipe", base, response)
		scriptResponse(t, sdkConfig, "run_jobs_update_ctrldb-test-wipe", `{}`, 0)
		before := parsedJobObservation(t, client, spec, base)
		_, err := client.UpdateJob(context.Background(), validAuthorization(), validIntent(), desiredResources()[0], before, spec)
		var failure *RunError
		if !errors.As(err, &failure) || failure.Kind() != RunFailureVerification || failure.Mutation() != domain.MutationOccurred {
			t.Fatalf("%s: UpdateJob() error = %v", name, err)
		}
	}
	client, sdkConfig := testRunClient(t)
	scriptResponse(t, sdkConfig, "run_jobs_list", jobIdentityJSON(runTestJobUID), 0)
	scriptResponse(t, sdkConfig, "run_jobs_describe_ctrldb-test-wipe", `{"metadata":{"name":"ctrldb-test-wipe","generation":1},"unexpected":true}`, 0)
	if _, err := client.DescribeJob(context.Background(), validAuthorization(), validIntent(), desiredResources()[0], spec); err == nil {
		t.Fatal("unknown provider field must fail closed")
	}
}

func TestRunProviderDocumentsRejectCaseFoldedDuplicateFields(t *testing.T) {
	client, sdkConfig := testRunClient(t)
	spec := validJobSpec()
	response := strings.Replace(jobJSON(runTestImage, spec.Args, 1, 1), `"name":"ctrldb-test-wipe"`, `"name":"ctrldb-test-wipe","Name":"ctrldb-test-other"`, 1)
	scriptResponse(t, sdkConfig, "run_jobs_list", jobIdentityJSON(runTestJobUID), 0)
	scriptResponse(t, sdkConfig, "run_jobs_describe_ctrldb-test-wipe", response, 0)
	var failure *RunError
	if _, err := client.DescribeJob(context.Background(), validAuthorization(), validIntent(), desiredResources()[0], spec); !errors.As(err, &failure) || failure.Kind() != RunFailureSchema {
		t.Fatalf("folded duplicate error = %v", err)
	}
}

func TestRunJobDescribeReportsAbsenceWithoutGuessing(t *testing.T) {
	client, sdkConfig := testRunClient(t)
	scriptResponse(t, sdkConfig, "run_jobs_list", `[]`, 0)
	observed, err := client.DescribeJob(context.Background(), validAuthorization(), validIntent(), desiredResources()[0], validJobSpec())
	if err != nil || observed.Present || !observed.Sealed() {
		t.Fatalf("DescribeJob() = %+v, %v", observed, err)
	}
}

func TestRunExecutionParserRequiresOneTerminalSuccessfulTask(t *testing.T) {
	t.Parallel()
	valid := `{"metadata":{"name":"ctrldb-test-wipe-abcde","uid":"01234567-89ab-cdef-0123-456789abcdef","generation":1},"spec":{"taskCount":1,"parallelism":1},"status":{"observedGeneration":1,"runningCount":0,"succeededCount":1,"failedCount":0,"cancelledCount":0,"retriedCount":0,"startTime":"2026-09-09T20:00:00Z","completionTime":"2026-09-09T20:00:30Z","conditions":[{"type":"ResourcesAvailable","status":"True"},{"type":"Completed","status":"True"}]}}`
	observed, err := parseRunExecution([]byte(valid))
	if err != nil || !observed.Sealed() || observed.SucceededCount != 1 || observed.ProviderID != runTestJobUID {
		t.Fatalf("parseRunExecution() = %#v, %v", observed, err)
	}
	for name, input := range map[string]string{
		"failed":        strings.Replace(valid, `"failedCount":0`, `"failedCount":1`, 1),
		"retried":       strings.Replace(valid, `"retriedCount":0`, `"retriedCount":1`, 1),
		"not complete":  strings.Replace(valid, `"type":"Completed","status":"True"`, `"type":"Completed","status":"False"`, 1),
		"duplicate":     strings.Replace(valid, `{"type":"Completed","status":"True"}`, `{"type":"Completed","status":"True"},{"type":"Completed","status":"True"}`, 1),
		"unknown field": strings.Replace(valid, `"generation":1`, `"generation":1,"message":"provider text"`, 1),
		"bad time":      strings.Replace(valid, `"completionTime":"2026-09-09T20:00:30Z"`, `"completionTime":"2026-09-09T19:59:59Z"`, 1),
	} {
		if _, err := parseRunExecution([]byte(input)); !errors.Is(err, ErrRunRejected) {
			t.Errorf("%s error = %v", name, err)
		}
	}
}

func TestRunJobMutationRequiresSealedFreshIncarnation(t *testing.T) {
	spec := validJobSpec()
	baseJSON := jobJSON(runTestImage, spec.Args, 1, 1)

	t.Run("tampered observation", func(t *testing.T) {
		client, sdkConfig := testRunClient(t)
		before := parsedJobObservation(t, client, spec, baseJSON)
		before.ProviderID = "replacement"
		var failure *RunError
		if _, err := client.UpdateJob(context.Background(), validAuthorization(), validIntent(), desiredResources()[0], before, spec); !errors.As(err, &failure) || failure.Kind() != RunFailureUnsealed {
			t.Fatalf("tampered observation error = %v", err)
		}
		if commands := commandLog(t, sdkConfig); len(commands) != 0 {
			t.Fatalf("tampered observation ran a process: %v", commands)
		}
	})

	t.Run("tampered match result", func(t *testing.T) {
		client, sdkConfig := testRunClient(t)
		before := parsedJobObservation(t, client, spec, baseJSON)
		before.Matches = !before.Matches
		var failure *RunError
		if _, err := client.UpdateJob(context.Background(), validAuthorization(), validIntent(), desiredResources()[0], before, spec); !errors.As(err, &failure) || failure.Kind() != RunFailureUnsealed {
			t.Fatalf("tampered match result error = %v", err)
		}
		if commands := commandLog(t, sdkConfig); len(commands) != 0 {
			t.Fatalf("tampered match result ran a process: %v", commands)
		}
	})

	t.Run("drift before update", func(t *testing.T) {
		client, sdkConfig := testRunClient(t)
		before := parsedJobObservation(t, client, spec, baseJSON)
		drifted := strings.Replace(baseJSON, `"memory":"512Mi"`, `"memory":"1Gi"`, 1)
		scriptResponse(t, sdkConfig, "run_jobs_list", jobIdentityJSON(runTestJobUID), 0)
		scriptResponse(t, sdkConfig, "run_jobs_describe_ctrldb-test-wipe", drifted, 0)
		var failure *RunError
		if _, err := client.UpdateJob(context.Background(), validAuthorization(), validIntent(), desiredResources()[0], before, spec); !errors.As(err, &failure) || failure.Kind() != RunFailureDrift {
			t.Fatalf("drift error = %v", err)
		}
		for _, command := range commandLog(t, sdkConfig) {
			if strings.Contains(command, " jobs update ") {
				t.Fatalf("drifted job was updated: %v", commandLog(t, sdkConfig))
			}
		}
	})

	t.Run("replacement after update", func(t *testing.T) {
		client, sdkConfig := testRunClient(t)
		before := parsedJobObservation(t, client, spec, baseJSON)
		replacementUID := "99999999-9999-4999-8999-999999999999"
		scriptResponseSequence(t, sdkConfig, "run_jobs_list", jobIdentityJSON(runTestJobUID), jobIdentityJSON(replacementUID))
		scriptResponseSequence(t, sdkConfig, "run_jobs_describe_ctrldb-test-wipe", baseJSON, jobJSONWithUID(replacementUID, runTestImage, spec.Args, 2, 2))
		scriptResponse(t, sdkConfig, "run_jobs_update_ctrldb-test-wipe", `{}`, 0)
		var failure *RunError
		if _, err := client.UpdateJob(context.Background(), validAuthorization(), validIntent(), desiredResources()[0], before, spec); !errors.As(err, &failure) || failure.Kind() != RunFailureVerification || failure.Mutation() != domain.MutationOccurred {
			t.Fatalf("replacement error = %v", err)
		}
	})
}

func TestRunJobAmbiguousMutationNeverClaimsOwnership(t *testing.T) {
	spec := validJobSpec()
	client, sdkConfig := testRunClient(t)
	scriptResponseSequence(t, sdkConfig, "run_jobs_list", `[]`, jobIdentityJSON(runTestJobUID))
	scriptResponse(t, sdkConfig, "run_jobs_create_ctrldb-test-wipe", "provider diagnostic", 1)
	scriptResponse(t, sdkConfig, "run_jobs_describe_ctrldb-test-wipe", jobJSON(runTestImage, spec.Args, 1, 1), 0)
	observed, err := client.CreateJob(context.Background(), validAuthorization(), validIntent(), desiredResources()[0], absentJobObservation(), spec)
	var failure *RunError
	if !errors.As(err, &failure) || failure.Kind() != RunFailureProcess || failure.Mutation() != domain.MutationUnknown || !observed.Present || !observed.Matches {
		t.Fatalf("ambiguous create = %+v, %v", observed, err)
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
		_, err := client.CreateJob(context.Background(), validAuthorization(), validIntent(), desiredResources()[0], absentJobObservation(), spec)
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
		"retry contract changed": func(_ *RunMutationAuthorization, i *bootstrap.StepIntent, _ []bootstrap.DesiredResource) {
			i.Retry.MaxAttempts = 4
		},
		"dependency changed": func(_ *RunMutationAuthorization, i *bootstrap.StepIntent, _ []bootstrap.DesiredResource) {
			i.Dependencies = []string{"t5-identities"}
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
		"provider identity changed": func(_ *RunMutationAuthorization, _ *bootstrap.StepIntent, r []bootstrap.DesiredResource) {
			r[0].ProviderID = "projects/example-project/regions/us-central1/run.job/other"
		},
	}
	for name, mutate := range tests {
		authorization, intent, resources := validAuthorization(), validIntent(), desiredResources()
		mutate(&authorization, &intent, resources)
		_, err := client.CreateJob(context.Background(), authorization, intent, resources[0], absentJobObservation(), validJobSpec())
		var failure *RunError
		if !errors.As(err, &failure) || failure.Kind() != RunFailureUnauthorized {
			t.Fatalf("%s: CreateJob() error = %v", name, err)
		}
	}
	if commands := commandLog(t, sdkConfig); len(commands) != 0 {
		t.Fatalf("no process may run without authorization: %v", commands)
	}
}

func TestRunMutationRechecksTrustedClockImmediatelyBeforeProcess(t *testing.T) {
	base := validAuthorization()
	for name, final := range map[string]time.Time{
		"expired":   base.ValidUntil,
		"regressed": base.Now.Add(-time.Second),
	} {
		t.Run(name, func(t *testing.T) {
			values := []time.Time{base.Now, final}
			index := 0
			client, sdkConfig := testRunClientWithClock(t, func() time.Time {
				value := values[index]
				if index < len(values)-1 {
					index++
				}
				return value
			})
			scriptResponse(t, sdkConfig, "run_jobs_list", `[]`, 0)
			_, err := client.CreateJob(context.Background(), base, validIntent(), desiredResources()[0], absentJobObservation(), validJobSpec())
			var failure *RunError
			if !errors.As(err, &failure) || failure.Kind() != RunFailureUnauthorized {
				t.Fatalf("CreateJob() error = %v", err)
			}
			if commands := commandLog(t, sdkConfig); len(commands) != 1 || !strings.Contains(commands[0], "run jobs list") {
				t.Fatalf("stale authorization must not run a mutation: %v", commands)
			}
		})
	}
}

func TestSchedulerCreateUsesOAuthAgainstExactRunJobsV2Endpoint(t *testing.T) {
	client, sdkConfig := testRunClient(t)
	scriptResponseSequence(t, sdkConfig, "scheduler_jobs_list", `[]`, schedulerIdentityJSON())
	scriptResponse(t, sdkConfig, "scheduler_jobs_create_http_ctrldb-test-wipe-schedule", `{}`, 0)
	scriptResponse(t, sdkConfig, "scheduler_jobs_describe_ctrldb-test-wipe-schedule", schedulerJSON(schedulerV2URI, schedulerOAuth), 0)
	observed, err := client.CreateSchedulerJob(context.Background(), validAuthorization(), validIntent(), desiredResources(), absentSchedulerObservation(), validSchedulerSpec())
	if err != nil || !observed.Matches || observed.URI != schedulerV2URI || observed.OAuthAccount != runTestSA {
		t.Fatalf("CreateSchedulerJob() = %+v, %v", observed, err)
	}
	commands := commandLog(t, sdkConfig)
	list := "scheduler jobs list --location=us-central1 --filter=name=projects/example-project/locations/us-central1/jobs/ctrldb-test-wipe-schedule --account=" +
		runTestAccount + " --project=" + runTestProject + " --quiet --verbosity=error --format=" + schedulerIdentityFormat
	want := "scheduler jobs create http ctrldb-test-wipe-schedule --location=us-central1 --schedule=0 20 * * * --time-zone=UTC --attempt-deadline=300s --max-retry-attempts=0 --uri=" +
		schedulerV2URI + " --http-method=post --oauth-service-account-email=" + runTestSA + " --oauth-token-scope=" + CloudPlatformOAuthScope +
		" --account=" + runTestAccount + " --project=" + runTestProject + " --quiet --verbosity=error --format=" + schedulerFormat
	describe := "scheduler jobs describe ctrldb-test-wipe-schedule --location=us-central1 --account=" + runTestAccount + " --project=" + runTestProject +
		" --quiet --verbosity=error --format=" + schedulerFormat
	if !slices.Equal(commands, []string{list, want, list, describe}) {
		t.Fatalf("argv = %q\nwant %q", commands, []string{list, want, list, describe})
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
		scriptResponseSequence(t, sdkConfig, "scheduler_jobs_list", `[]`, schedulerIdentityJSON())
		scriptResponse(t, sdkConfig, "scheduler_jobs_create_http_ctrldb-test-wipe-schedule", `{}`, 0)
		scriptResponse(t, sdkConfig, "scheduler_jobs_describe_ctrldb-test-wipe-schedule", test.response, 0)
		_, err := client.CreateSchedulerJob(context.Background(), validAuthorization(), validIntent(), desiredResources(), absentSchedulerObservation(), validSchedulerSpec())
		var failure *RunError
		if !errors.As(err, &failure) || failure.Kind() != test.kind || failure.Mutation() != domain.MutationOccurred {
			t.Fatalf("%s: CreateSchedulerJob() error = %v, want %s", name, err, test.kind)
		}
	}
	client, sdkConfig := testRunClient(t)
	spec := validSchedulerSpec()
	spec.ServiceAccount = "ctrldb-test-wipe@foreign-project-42.iam.gserviceaccount.com"
	_, err := client.CreateSchedulerJob(context.Background(), validAuthorization(), validIntent(), desiredResources(), absentSchedulerObservation(), spec)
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

func TestSchedulerCreateRequiresSealedFreshAbsence(t *testing.T) {
	spec := validSchedulerSpec()

	t.Run("tampered observation", func(t *testing.T) {
		client, sdkConfig := testRunClient(t)
		before := absentSchedulerObservation()
		before.Name = "other"
		var failure *RunError
		if _, err := client.CreateSchedulerJob(context.Background(), validAuthorization(), validIntent(), desiredResources(), before, spec); !errors.As(err, &failure) || failure.Kind() != RunFailureUnsealed {
			t.Fatalf("tampered observation error = %v", err)
		}
		if commands := commandLog(t, sdkConfig); len(commands) != 0 {
			t.Fatalf("tampered observation ran a process: %v", commands)
		}
	})

	t.Run("tampered match result", func(t *testing.T) {
		client, sdkConfig := testRunClient(t)
		before := absentSchedulerObservation()
		before.Matches = !before.Matches
		var failure *RunError
		if _, err := client.CreateSchedulerJob(context.Background(), validAuthorization(), validIntent(), desiredResources(), before, spec); !errors.As(err, &failure) || failure.Kind() != RunFailureUnsealed {
			t.Fatalf("tampered match result error = %v", err)
		}
		if commands := commandLog(t, sdkConfig); len(commands) != 0 {
			t.Fatalf("tampered match result ran a process: %v", commands)
		}
	})

	t.Run("preexisting job", func(t *testing.T) {
		client, sdkConfig := testRunClient(t)
		scriptResponse(t, sdkConfig, "scheduler_jobs_list", schedulerIdentityJSON(), 0)
		scriptResponse(t, sdkConfig, "scheduler_jobs_describe_ctrldb-test-wipe-schedule", schedulerJSON(schedulerV2URI, schedulerOAuth), 0)
		var failure *RunError
		if _, err := client.CreateSchedulerJob(context.Background(), validAuthorization(), validIntent(), desiredResources(), absentSchedulerObservation(), spec); !errors.As(err, &failure) || failure.Kind() != RunFailureDrift {
			t.Fatalf("preexisting job error = %v", err)
		}
		for _, command := range commandLog(t, sdkConfig) {
			if strings.Contains(command, " jobs create ") {
				t.Fatalf("preexisting scheduler was mutated: %v", commandLog(t, sdkConfig))
			}
		}
	})

	t.Run("ambiguous create", func(t *testing.T) {
		client, sdkConfig := testRunClient(t)
		scriptResponseSequence(t, sdkConfig, "scheduler_jobs_list", `[]`, schedulerIdentityJSON())
		scriptResponse(t, sdkConfig, "scheduler_jobs_create_http_ctrldb-test-wipe-schedule", "provider diagnostic", 1)
		scriptResponse(t, sdkConfig, "scheduler_jobs_describe_ctrldb-test-wipe-schedule", schedulerJSON(schedulerV2URI, schedulerOAuth), 0)
		observed, err := client.CreateSchedulerJob(context.Background(), validAuthorization(), validIntent(), desiredResources(), absentSchedulerObservation(), spec)
		var failure *RunError
		if !errors.As(err, &failure) || failure.Kind() != RunFailureProcess || failure.Mutation() != domain.MutationUnknown || !observed.Present || !observed.Matches {
			t.Fatalf("ambiguous create = %+v, %v", observed, err)
		}
	})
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
		Instances: []cleanup.InstanceObservation{{Identity: identity(isolation.ComputeInstanceKind, isolation.ResourceScopeZone, "us-central1-a", "ctrldb-test-run-0a1b-node"), ProviderID: "1001", Labels: labels, CreatedAt: old}},
		Disks: []cleanup.DiskObservation{
			{Identity: identity(isolation.ComputeDiskKind, isolation.ResourceScopeZone, "us-central1-a", "ctrldb-test-run-0a1b-data"), ProviderID: "2001", Labels: labels, CreatedAt: old},
			{Identity: identity(isolation.ComputeDiskKind, isolation.ResourceScopeRegion, "us-central1", "ctrldb-test-run-0a1b-regional"), ProviderID: "2002", Labels: labels, CreatedAt: old},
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
	labels := `"labels":{"managed-by":"ctrldb","environment":"disposable","purpose":"test","run-id":"run-0a1b"}`
	scriptResponse(t, sdkConfig, "compute_instances_describe_ctrldb-test-run-0a1b-node",
		`{"name":"ctrldb-test-run-0a1b-node","id":"1001","zone":"https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a","creationTimestamp":"2026-09-09T13:00:00Z",`+labels+`,"disks":[]}`, 0)
	scriptResponse(t, sdkConfig, "compute_disks_describe_ctrldb-test-run-0a1b-data",
		`{"name":"ctrldb-test-run-0a1b-data","id":"2001","zone":"https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a","creationTimestamp":"2026-09-09T13:00:00Z",`+labels+`,"users":[]}`, 0)
	scriptResponse(t, sdkConfig, "compute_disks_describe_ctrldb-test-run-0a1b-regional",
		`{"name":"ctrldb-test-run-0a1b-regional","id":"2002","region":"https://compute.googleapis.com/compute/v1/projects/example-project/regions/us-central1","creationTimestamp":"2026-09-09T13:00:00Z",`+labels+`,"users":[]}`, 0)
	scriptResponse(t, sdkConfig, "compute_instances_list", `[]`, 0)
	scriptResponse(t, sdkConfig, "compute_disks_list", `[]`, 0)
	for _, key := range []string{"compute_instances_delete_ctrldb-test-run-0a1b-node", "compute_disks_delete_ctrldb-test-run-0a1b-data", "compute_disks_delete_ctrldb-test-run-0a1b-regional"} {
		scriptResponse(t, sdkConfig, key, `{}`, 0)
	}
	selection := wipeSelection(t, runTestProject)
	for _, deletion := range selection.Deletions {
		if err := deleter.Delete(context.Background(), deletion); err != nil {
			t.Fatalf("Delete(%s) error = %v", deletion.Identity.Name, err)
		}
	}
	commands := commandLog(t, sdkConfig)
	identity := " --account=" + runTestAccount + " --project=" + runTestProject + " --quiet --verbosity=error"
	want := []string{
		"compute instances describe ctrldb-test-run-0a1b-node --zone=us-central1-a" + identity + " --format=" + wipeInstancesFormat,
		"compute instances delete ctrldb-test-run-0a1b-node --zone=us-central1-a --keep-disks=all" + identity + " --format=" + deleteFormat,
		"compute instances list --filter=name=ctrldb-test-run-0a1b-node --zones=us-central1-a" + identity + " --format=" + deletionIdentityFormat,
		"compute disks describe ctrldb-test-run-0a1b-regional --region=us-central1" + identity + " --format=" + wipeDisksFormat,
		"compute disks delete ctrldb-test-run-0a1b-regional --region=us-central1" + identity + " --format=" + deleteFormat,
		"compute disks list --filter=name=ctrldb-test-run-0a1b-regional --regions=us-central1" + identity + " --format=" + deletionIdentityFormat,
		"compute disks describe ctrldb-test-run-0a1b-data --zone=us-central1-a" + identity + " --format=" + wipeDisksFormat,
		"compute disks delete ctrldb-test-run-0a1b-data --zone=us-central1-a" + identity + " --format=" + deleteFormat,
		"compute disks list --filter=name=ctrldb-test-run-0a1b-data --zones=us-central1-a" + identity + " --format=" + deletionIdentityFormat,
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
	if commands := commandLog(t, sdkConfig); len(commands) != 9 {
		t.Fatalf("rejected deletions must not run: %v", commands)
	}
}

func TestWipeDeleterRejectsReplacementAndRequiresObservedAbsence(t *testing.T) {
	selection := wipeSelection(t, runTestProject)
	deletion := selection.Deletions[0]

	t.Run("same name replacement", func(t *testing.T) {
		client, sdkConfig := testRunClient(t)
		scriptResponse(t, sdkConfig, "compute_instances_describe_ctrldb-test-run-0a1b-node", wipeInstanceObservationJSON("9999"), 0)
		var failure *RunError
		if err := client.WipeDeleter().Delete(context.Background(), deletion); !errors.As(err, &failure) || failure.Kind() != RunFailureDrift {
			t.Fatalf("replacement error = %v", err)
		}
		if commands := commandLog(t, sdkConfig); len(commands) != 1 || !strings.Contains(commands[0], " instances describe ") {
			t.Fatalf("replacement must stop before delete: %v", commands)
		}
	})

	t.Run("resource still present", func(t *testing.T) {
		client, sdkConfig := testRunClient(t)
		scriptResponse(t, sdkConfig, "compute_instances_describe_ctrldb-test-run-0a1b-node", wipeInstanceObservationJSON("1001"), 0)
		scriptResponse(t, sdkConfig, "compute_instances_delete_ctrldb-test-run-0a1b-node", `{}`, 0)
		scriptResponse(t, sdkConfig, "compute_instances_list", `[{"name":"ctrldb-test-run-0a1b-node","id":"1001","zone":"https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a","region":""}]`, 0)
		var failure *RunError
		if err := client.WipeDeleter().Delete(context.Background(), deletion); !errors.As(err, &failure) || failure.Kind() != RunFailureVerification {
			t.Fatalf("presence error = %v", err)
		}
	})

	t.Run("delete and absence observation both fail", func(t *testing.T) {
		client, sdkConfig := testRunClient(t)
		scriptResponse(t, sdkConfig, "compute_instances_describe_ctrldb-test-run-0a1b-node", wipeInstanceObservationJSON("1001"), 0)
		scriptResponse(t, sdkConfig, "compute_instances_delete_ctrldb-test-run-0a1b-node", ``, 1)
		scriptResponse(t, sdkConfig, "compute_instances_list", ``, 1)
		var failure *RunError
		if err := client.WipeDeleter().Delete(context.Background(), deletion); !errors.As(err, &failure) ||
			failure.Kind() != RunFailureProcess || failure.Mutation() != domain.MutationUnknown {
			t.Fatalf("ambiguous deletion error = %v", err)
		}
	})
}

func TestWipeDeleterRechecksInventoryWindowImmediatelyBeforeDelete(t *testing.T) {
	selection := wipeSelection(t, runTestProject)
	deletion := selection.Deletions[0]
	for name, third := range map[string]time.Time{
		"expired":   deletion.ValidUntil,
		"regressed": deletion.SelectedAt.Add(-time.Second),
	} {
		t.Run(name, func(t *testing.T) {
			values := []time.Time{deletion.SelectedAt, deletion.SelectedAt, third}
			index := 0
			client, sdkConfig := testRunClientWithClock(t, func() time.Time {
				if index >= len(values) {
					return values[len(values)-1]
				}
				value := values[index]
				index++
				return value
			})
			scriptResponse(t, sdkConfig, "compute_instances_describe_ctrldb-test-run-0a1b-node", wipeInstanceObservationJSON("1001"), 0)
			var failure *RunError
			if err := client.WipeDeleter().Delete(context.Background(), deletion); !errors.As(err, &failure) || failure.Kind() != RunFailureUnauthorized {
				t.Fatalf("window error = %v", err)
			}
			if commands := commandLog(t, sdkConfig); len(commands) != 1 {
				t.Fatalf("expired window must stop before delete: %v", commands)
			}
		})
	}
}

const (
	wipeInstancesJSON = `[{"name":"ctrldb-test-run-0a1b-node","id":"1001","zone":"https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a","creationTimestamp":"2026-09-09T05:00:00.000-07:00","labels":{"managed-by":"ctrldb","environment":"disposable","purpose":"test","run-id":"run-0a1b"},"disks":[{"source":"https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/disks/ctrldb-test-run-0a1b-node"}]},{"name":"billing-web-1","id":"1002","zone":"https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a","creationTimestamp":"2025-01-01T00:00:00.000Z","labels":{"team":"web"},"disks":[]}]`
	wipeDisksJSON     = `[{"name":"ctrldb-test-run-0a1b-node","id":"2001","zone":"https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a","creationTimestamp":"2026-09-09T05:00:00.000-07:00","labels":{"managed-by":"ctrldb","environment":"disposable","purpose":"test","run-id":"run-0a1b"},"users":["https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/instances/ctrldb-test-run-0a1b-node"]}]`
	wipeFirewallsJSON = `[{"name":"ctrldb-test-iap-ssh","id":"3001","creationTimestamp":"2026-09-01T00:00:00.000Z","description":"ctrldb:permanent"},{"name":"default-allow-internal","id":"3002","creationTimestamp":"2024-01-01T00:00:00.000Z"}]`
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

func reversedJSONArray(t *testing.T, value string) string {
	t.Helper()
	var items []json.RawMessage
	if err := json.Unmarshal([]byte(value), &items); err != nil {
		t.Fatalf("decode array fixture: %v", err)
	}
	slices.Reverse(items)
	encoded, err := json.Marshal(items)
	if err != nil {
		t.Fatalf("encode reversed fixture: %v", err)
	}
	return string(encoded)
}

func TestObserveWipeInventoryIsExhaustiveTypedAndDeterministic(t *testing.T) {
	client, sdkConfig := testRunClient(t)
	scriptInventory(t, sdkConfig)
	first, err := client.ObserveWipeInventory(context.Background())
	if err != nil {
		t.Fatalf("ObserveWipeInventory() error = %v", err)
	}
	scriptResponse(t, sdkConfig, "compute_instances_list", reversedJSONArray(t, wipeInstancesJSON), 0)
	scriptResponse(t, sdkConfig, "compute_firewall-rules_list", reversedJSONArray(t, wipeFirewallsJSON), 0)
	second, err := client.ObserveWipeInventory(context.Background())
	if err != nil || first.Revision != second.Revision {
		t.Fatalf("inventory revision changed: %v", err)
	}
	if !first.Exhaustive || first.ProjectID != runTestProject || len(first.Instances) != 2 || len(first.Disks) != 1 || len(first.Firewalls) != 2 || len(first.Unsupported) != 0 {
		t.Fatalf("inventory = %+v", first)
	}
	var disposable cleanup.InstanceObservation
	for _, instance := range first.Instances {
		if instance.Identity.Name == "ctrldb-test-run-0a1b-node" {
			disposable = instance
		}
	}
	if got := disposable.CreatedAt; !got.Equal(time.Date(2026, 9, 9, 12, 0, 0, 0, time.UTC)) || got.Location() != time.UTC {
		t.Fatalf("creation time = %v", got)
	}
	if !slices.Equal(first.Disks[0].AttachedInstances, []string{"ctrldb-test-run-0a1b-node"}) || disposable.Labels[isolation.LabelRunID] != "run-0a1b" {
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
		"foreign attached disk": func() {
			foreign := strings.Replace(wipeInstancesJSON,
				"projects/example-project/zones/us-central1-a/disks/ctrldb-test-run-0a1b-node",
				"projects/foreign-project-42/zones/us-central1-a/disks/ctrldb-test-run-0a1b-node", 1)
			scriptResponse(t, sdkConfig, "compute_instances_list", foreign, 0)
		},
		"foreign disk user": func() {
			foreign := strings.Replace(wipeDisksJSON,
				"projects/example-project/zones/us-central1-a/instances/ctrldb-test-run-0a1b-node",
				"projects/foreign-project-42/zones/us-central1-a/instances/ctrldb-test-run-0a1b-node", 1)
			scriptResponse(t, sdkConfig, "compute_disks_list", foreign, 0)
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

func TestObserveWipeInventoryRejectsNonUTCClockBeforeAnyRead(t *testing.T) {
	client, sdkConfig := testRunClientWithClock(t, func() time.Time {
		return runTestNow.In(time.FixedZone("non-utc", 3600))
	})
	var failure *RunError
	if _, err := client.ObserveWipeInventory(context.Background()); !errors.As(err, &failure) || failure.Kind() != RunFailureInvalid {
		t.Fatalf("ObserveWipeInventory() error = %v", err)
	}
	if commands := commandLog(t, sdkConfig); len(commands) != 0 {
		t.Fatalf("invalid clock ran inventory commands: %v", commands)
	}
}
