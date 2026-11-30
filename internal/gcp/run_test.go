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
	"slices"
	"strconv"
	"strings"
	"sync"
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
	return scriptedHelperResponseIn(os.Getenv("CLOUDSDK_CONFIG"), args)
}

// scriptedHelperResponseIn serves the same responses for an explicit SDK
// config, so in-process provider fakes share them without process state.
func scriptedHelperResponseIn(config string, args []string) (string, int, bool) {
	plain := make([]string, 0, len(args))
	for _, arg := range args {
		if strings.HasPrefix(arg, "--") {
			continue
		}
		plain = append(plain, strings.ReplaceAll(arg, "/", "_"))
	}
	base := filepath.Join(config, "responses", strings.Join(plain, "_"))
	// A response installed for one exact --parent value distinguishes listings
	// that share positional arguments, such as tag bindings of two buckets.
	for _, arg := range args {
		if strings.HasPrefix(arg, "--parent=") {
			if _, err := os.Stat(base + ".parent." + backupHash([]byte(arg))); err == nil {
				base += ".parent." + backupHash([]byte(arg))
			}
		}
	}
	// An explicitly installed projection takes precedence; other fixtures keep
	// their positional-argument response behavior.
	for _, arg := range args {
		if strings.HasPrefix(arg, "--format=") {
			projected := base + "." + backupHash([]byte(arg))
			if _, err := os.Stat(projected); err == nil {
				base = projected
			}
		}
	}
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

// scriptParentResponse installs a response used only for one exact --parent.
func scriptParentResponse(t *testing.T, sdkConfig, key, parent, output string) {
	t.Helper()
	scriptResponse(t, sdkConfig, key+".parent."+backupHash([]byte("--parent="+parent)), output, 0)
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
	sdkConfig := filepath.Join(t.TempDir(), "run-adapter")
	if err := os.MkdirAll(filepath.Join(sdkConfig, "responses"), 0o700); err != nil {
		t.Fatalf("create SDK config fixture: %v", err)
	}
	client, err := NewRunClient(RunClientOptions{
		GoogleCredentialsFile: filepath.Join(t.TempDir(), "application_default_credentials.json"),
		// Fixture subprocess startup can be slow on a loaded host. These tests
		// exercise provider verification; process deadline tests use explicit short limits.
		Account: runTestAccount, Project: runTestProject, CommandTimeout: 30 * time.Second, Clock: clock,
	})
	if err != nil {
		t.Fatalf("NewRunClient() error = %v", err)
	}
	return client, sdkConfig
}

// scriptedInterpreter is the fixture interpreter behind the stable fake
// dispatcher that `info` reports, for tests that edit the fixture in place.
func scriptedInterpreter(t *testing.T, sdkConfig string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(sdkConfig, "responses", "info"))
	var info struct {
		Basic struct {
			Python string `json:"python_location"`
		} `json:"basic"`
	}
	if err != nil || json.Unmarshal(raw, &info) != nil || !filepath.IsAbs(info.Basic.Python) {
		t.Fatal("no scripted SDK interpreter")
	}
	return info.Basic.Python
}

// providerCommandLog is commandLog without the pinned-SDK runtime discovery
// (`gcloud info`), which a client performs once and then re-verifies locally.
func providerCommandLog(t *testing.T, sdkConfig string) []string {
	t.Helper()
	var commands []string
	for _, line := range commandLog(t, sdkConfig) {
		if !strings.HasPrefix(line, "info ") {
			commands = append(commands, line)
		}
	}
	return commands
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

// apiJob is a projected job fixture (jobJSON) as the Cloud Run v1 API sends
// it: the int64 task timeout as a decimal string, and a Ready condition.
func apiJob(projected string) string {
	document := strings.Replace(projected, `"timeoutSeconds":180`, `"timeoutSeconds":"180"`, 1)
	return strings.Replace(document, `"status":{`, `"status":{"conditions":[{"type":"Ready","status":"True"}],`, 1)
}

var runProviderUID = regexp.MustCompile(`"uid":"([^"]*)"`)

// runProvider is the Cloud Run v1 job and Cloud Scheduler v1 provider behind
// the Run client's official clients. It holds each provider document as the
// API sends it ("" is absent) and records every request as the operation it
// performs. A write stores the scripted after-write document when one is set,
// else the written document as the provider completes it; a nonzero
// writeStatus answers the write with that status after applying it (an
// ambiguous provider outcome).
type runProvider struct {
	t                   *testing.T
	mu                  sync.Mutex
	job, jobAfterWrite  string
	scheduler           string
	schedulerAfterWrite string
	writeStatus         int
	calls               []string
	bodies              [][]byte
}

func (p *runProvider) RoundTrip(req *http.Request) (*http.Response, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	reply := func(status int, body string) (*http.Response, error) {
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	}
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
	}
	write := func(stored string) (*http.Response, error) {
		p.bodies = append(p.bodies, body)
		if p.writeStatus != 0 {
			return reply(p.writeStatus, `{"error":{"code":500,"message":"provider diagnostic"}}`)
		}
		return reply(200, stored)
	}
	schedulerName := schedulerAPI[4:] + "/" + runTestSched
	switch req.URL.Host + " " + req.Method + " " + req.URL.Path {
	case "us-central1-run.googleapis.com GET " + runAPIJobs:
		p.calls = append(p.calls, "run jobs list")
		if p.job == "" {
			return reply(200, `{}`)
		}
		uid := runTestJobUID
		if match := runProviderUID.FindStringSubmatch(p.job); match != nil {
			uid = match[1]
		}
		return reply(200, `{"items":[{"metadata":{"name":"`+runTestJob+`","uid":"`+uid+`"}}]}`)
	case "us-central1-run.googleapis.com GET " + runAPIJob:
		p.calls = append(p.calls, "run jobs describe")
		if p.job == "" {
			return reply(404, `{"error":{"code":404}}`)
		}
		return reply(200, p.job)
	case "us-central1-run.googleapis.com POST " + runAPIJobs, "us-central1-run.googleapis.com PUT " + runAPIJob:
		if req.Method == http.MethodPost {
			p.calls = append(p.calls, "run jobs create")
		} else {
			p.calls = append(p.calls, "run jobs replace")
		}
		p.job = p.jobAfterWrite
		if p.job == "" {
			raw, _ := json.Marshal(runAPIJobDocument(p.t, body))
			p.job = string(raw)
		}
		return write(p.job)
	case "cloudscheduler.googleapis.com GET " + schedulerAPI:
		p.calls = append(p.calls, "scheduler jobs list")
		if p.scheduler == "" {
			return reply(200, `{}`)
		}
		return reply(200, `{"jobs":[{"name":"`+schedulerName+`"}]}`)
	case "cloudscheduler.googleapis.com GET " + schedulerAPI + "/" + runTestSched:
		p.calls = append(p.calls, "scheduler jobs describe")
		if p.scheduler == "" {
			return reply(404, `{"error":{"code":404}}`)
		}
		return reply(200, p.scheduler)
	case "cloudscheduler.googleapis.com POST " + schedulerAPI:
		p.calls = append(p.calls, "scheduler jobs create")
		p.scheduler = p.schedulerAfterWrite
		if p.scheduler == "" {
			var created map[string]any
			_ = json.Unmarshal(body, &created)
			created["state"], created["userUpdateTime"] = "ENABLED", "2026-09-09T20:00:00Z"
			if retry, ok := created["retryConfig"].(map[string]any); ok {
				delete(retry, "retryCount") // the provider omits the zero count
				retry["maxDoublings"] = 5
			}
			raw, _ := json.Marshal(created)
			p.scheduler = string(raw)
		}
		return write(p.scheduler)
	}
	p.calls = append(p.calls, req.Method+" "+req.URL.Path)
	p.t.Errorf("unexpected provider request %s %s", req.Method, req.URL)
	return nil, errors.New("unbound")
}

// scriptedRunClient is a Run client whose official clients reach provider
// through the ADC identity fixture.
func scriptedRunClient(t *testing.T, provider *runProvider) *RunClient {
	return scriptedRunClientWithClock(t, provider, runTestClock)
}

func scriptedRunClientWithClock(t *testing.T, provider *runProvider, clock func() time.Time) *RunClient {
	t.Helper()
	provider.t = t
	saved := runBootstrapPollInterval
	runBootstrapPollInterval = time.Millisecond
	t.Cleanup(func() { runBootstrapPollInterval = saved })
	client, _ := testRunClientWithClock(t, clock)
	r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", runTestAccount), identityProjectFixture, 200)
	base := r.base
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "us-central1-run.googleapis.com" || req.URL.Host == "cloudscheduler.googleapis.com" {
			return provider.RoundTrip(req)
		}
		return base.RoundTrip(req)
	})
	client.googleIdentity = r
	return client
}

// requireNoCalls fails the test if the provider saw any request.
func (p *runProvider) requireNoCalls(t *testing.T, what string) {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.calls) != 0 {
		t.Fatalf("%s reached the provider: %v", what, p.calls)
	}
}

func TestNewRunClientRejectsIncompleteIdentity(t *testing.T) {
	base := RunClientOptions{GoogleCredentialsFile: filepath.Join(t.TempDir(), "adc.json"),
		Account: runTestAccount, Project: runTestProject, CommandTimeout: time.Second, Clock: runTestClock}
	for name, mutate := range map[string]func(*RunClientOptions){
		"missing account":   func(options *RunClientOptions) { options.Account = "" },
		"missing project":   func(options *RunClientOptions) { options.Project = "" },
		"malformed project": func(options *RunClientOptions) { options.Project = "Example Project" },
		"missing clock":     func(options *RunClientOptions) { options.Clock = nil },
		"long timeout":      func(options *RunClientOptions) { options.CommandTimeout = time.Hour },
		"relative ADC":      func(options *RunClientOptions) { options.GoogleCredentialsFile = "adc.json" },
	} {
		options := base
		mutate(&options)
		if _, err := NewRunClient(options); !errors.Is(err, ErrRunRejected) {
			t.Fatalf("%s: NewRunClient() error = %v", name, err)
		}
	}
}

func TestRunJobCreateRendersFixedForegroundArgvAndVerifies(t *testing.T) {
	provider := &runProvider{}
	client := scriptedRunClient(t, provider)
	spec := validJobSpec()
	observed, err := client.CreateJob(context.Background(), validAuthorization(), validIntent(), desiredResources()[0], absentJobObservation(), spec)
	if err != nil || !observed.Matches || observed.ImageDigest != runTestImage {
		t.Fatalf("CreateJob() = %+v, %v", observed, err)
	}
	// Fresh absence, one foreground create waited to readiness, then the
	// independent verification read. The job is never executed.
	want := []string{"run jobs list", "run jobs create", "run jobs describe", "run jobs list", "run jobs describe"}
	if !slices.Equal(provider.calls, want) {
		t.Fatalf("calls = %q\nwant %q", provider.calls, want)
	}
	// The one write is the fixed job: the digest image, the fixed command and
	// arguments, one task without parallelism or retries, the explicit task
	// timeout, limits and service account.
	var sent struct {
		Spec struct {
			Template struct {
				Metadata struct {
					Labels map[string]string `json:"labels"`
				} `json:"metadata"`
			} `json:"template"`
		} `json:"spec"`
	}
	if len(provider.bodies) != 1 || json.Unmarshal(provider.bodies[0], &sent) != nil {
		t.Fatalf("create bodies = %q", provider.bodies)
	}
	nonce := sent.Spec.Template.Metadata.Labels[runJobNonceLabel]
	expected, err := runJobExpectedCreate(runTestProject, spec, nonce)
	if err != nil || !regexp.MustCompile(`^[0-9a-f]{12}$`).MatchString(nonce) || !sameIAMWriteJSON(provider.bodies[0], expected) {
		t.Fatalf("create body = %s\nwant %s", provider.bodies[0], expected)
	}
	if strings.Contains(string(provider.bodies[0]), ":latest") {
		t.Fatal("create body names a floating tag")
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
		provider := &runProvider{job: apiJob(base), jobAfterWrite: apiJob(response)}
		client := scriptedRunClient(t, provider)
		before := parsedJobObservation(t, client, spec, base)
		_, err := client.UpdateJob(context.Background(), validAuthorization(), validIntent(), desiredResources()[0], before, spec)
		var failure *RunError
		if !errors.As(err, &failure) || failure.Kind() != RunFailureVerification || failure.Mutation() != domain.MutationOccurred {
			t.Fatalf("%s: UpdateJob() error = %v", name, err)
		}
		if !slices.Contains(provider.calls, "run jobs replace") {
			t.Fatalf("%s: update was not written: %v", name, provider.calls)
		}
	}
	provider := &runProvider{job: `{"metadata":{"name":"ctrldb-test-wipe","generation":1},"unexpected":true}`}
	client := scriptedRunClient(t, provider)
	if _, err := client.DescribeJob(context.Background(), validAuthorization(), validIntent(), desiredResources()[0], spec); err == nil {
		t.Fatal("unknown provider field must fail closed")
	}
}

func TestRunProviderDocumentsRejectCaseFoldedDuplicateFields(t *testing.T) {
	spec := validJobSpec()
	response := strings.Replace(jobJSON(runTestImage, spec.Args, 1, 1), `"name":"ctrldb-test-wipe"`, `"name":"ctrldb-test-wipe","Name":"ctrldb-test-other"`, 1)
	client := scriptedRunClient(t, &runProvider{job: apiJob(response)})
	// The generated decoder would read the folded key and the projection the
	// exact one; the transport refuses the document before either.
	var failure *RunError
	if _, err := client.DescribeJob(context.Background(), validAuthorization(), validIntent(), desiredResources()[0], spec); !errors.As(err, &failure) ||
		failure.Kind() != RunFailureProcess || failure.Mutation() != domain.MutationNotOccurred {
		t.Fatalf("folded duplicate error = %v", err)
	}
	if _, err := client.parseJob([]byte(response), spec, schemaRunJobDescribe); !errors.As(err, &failure) || failure.Kind() != RunFailureSchema {
		t.Fatalf("folded duplicate parse error = %v", err)
	}
}

func TestRunJobDescribeReportsAbsenceWithoutGuessing(t *testing.T) {
	provider := &runProvider{}
	client := scriptedRunClient(t, provider)
	observed, err := client.DescribeJob(context.Background(), validAuthorization(), validIntent(), desiredResources()[0], validJobSpec())
	if err != nil || observed.Present || !observed.Sealed() {
		t.Fatalf("DescribeJob() = %+v, %v", observed, err)
	}
	if !slices.Equal(provider.calls, []string{"run jobs list"}) {
		t.Fatalf("absence was not taken from the exhaustive list: %v", provider.calls)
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
		provider := &runProvider{job: apiJob(baseJSON)}
		client := scriptedRunClient(t, provider)
		before := parsedJobObservation(t, client, spec, baseJSON)
		before.ProviderID = "replacement"
		var failure *RunError
		if _, err := client.UpdateJob(context.Background(), validAuthorization(), validIntent(), desiredResources()[0], before, spec); !errors.As(err, &failure) || failure.Kind() != RunFailureUnsealed {
			t.Fatalf("tampered observation error = %v", err)
		}
		provider.requireNoCalls(t, "tampered observation")
	})

	t.Run("tampered match result", func(t *testing.T) {
		provider := &runProvider{job: apiJob(baseJSON)}
		client := scriptedRunClient(t, provider)
		before := parsedJobObservation(t, client, spec, baseJSON)
		before.Matches = !before.Matches
		var failure *RunError
		if _, err := client.UpdateJob(context.Background(), validAuthorization(), validIntent(), desiredResources()[0], before, spec); !errors.As(err, &failure) || failure.Kind() != RunFailureUnsealed {
			t.Fatalf("tampered match result error = %v", err)
		}
		provider.requireNoCalls(t, "tampered match result")
	})

	t.Run("drift before update", func(t *testing.T) {
		drifted := strings.Replace(baseJSON, `"memory":"512Mi"`, `"memory":"1Gi"`, 1)
		provider := &runProvider{job: apiJob(drifted)}
		client := scriptedRunClient(t, provider)
		before := parsedJobObservation(t, client, spec, baseJSON)
		var failure *RunError
		if _, err := client.UpdateJob(context.Background(), validAuthorization(), validIntent(), desiredResources()[0], before, spec); !errors.As(err, &failure) || failure.Kind() != RunFailureDrift {
			t.Fatalf("drift error = %v", err)
		}
		if !slices.Equal(provider.calls, []string{"run jobs list", "run jobs describe"}) {
			t.Fatalf("drifted job was updated: %v", provider.calls)
		}
	})

	t.Run("replacement after update", func(t *testing.T) {
		replacementUID := "99999999-9999-4999-8999-999999999999"
		provider := &runProvider{job: apiJob(baseJSON), jobAfterWrite: apiJob(jobJSONWithUID(replacementUID, runTestImage, spec.Args, 2, 2))}
		client := scriptedRunClient(t, provider)
		before := parsedJobObservation(t, client, spec, baseJSON)
		var failure *RunError
		if _, err := client.UpdateJob(context.Background(), validAuthorization(), validIntent(), desiredResources()[0], before, spec); !errors.As(err, &failure) || failure.Kind() != RunFailureVerification || failure.Mutation() != domain.MutationOccurred {
			t.Fatalf("replacement error = %v", err)
		}
	})
}

func TestRunJobAmbiguousMutationNeverClaimsOwnership(t *testing.T) {
	spec := validJobSpec()
	// The provider creates the job but answers the create with an error.
	provider := &runProvider{writeStatus: http.StatusInternalServerError}
	client := scriptedRunClient(t, provider)
	observed, err := client.CreateJob(context.Background(), validAuthorization(), validIntent(), desiredResources()[0], absentJobObservation(), spec)
	var failure *RunError
	if !errors.As(err, &failure) || failure.Kind() != RunFailureProcess || failure.Mutation() != domain.MutationUnknown || !observed.Present || !observed.Matches {
		t.Fatalf("ambiguous create = %+v, %v", observed, err)
	}
	if strings.Count(strings.Join(provider.calls, "\n"), "run jobs create") != 1 {
		t.Fatalf("ambiguous create was retried: %v", provider.calls)
	}
}

func TestRunJobSpecRejectsFloatingTagsAndInvalidNames(t *testing.T) {
	provider := &runProvider{}
	client := scriptedRunClient(t, provider)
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
	provider.requireNoCalls(t, "a rejected spec")
}

func TestRunAuthorizationFailsClosedBeforeAnyProcess(t *testing.T) {
	provider := &runProvider{}
	client := scriptedRunClient(t, provider)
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
	provider.requireNoCalls(t, "an unauthorized mutation")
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
			provider := &runProvider{}
			client := scriptedRunClientWithClock(t, provider, func() time.Time {
				value := values[index]
				if index < len(values)-1 {
					index++
				}
				return value
			})
			_, err := client.CreateJob(context.Background(), base, validIntent(), desiredResources()[0], absentJobObservation(), validJobSpec())
			var failure *RunError
			if !errors.As(err, &failure) || failure.Kind() != RunFailureUnauthorized {
				t.Fatalf("CreateJob() error = %v", err)
			}
			if !slices.Equal(provider.calls, []string{"run jobs list"}) {
				t.Fatalf("stale authorization must not run a mutation: %v", provider.calls)
			}
		})
	}
}

func TestSchedulerCreateUsesOAuthAgainstExactRunJobsV2Endpoint(t *testing.T) {
	provider := &runProvider{}
	client := scriptedRunClient(t, provider)
	observed, err := client.CreateSchedulerJob(context.Background(), validAuthorization(), validIntent(), desiredResources(), absentSchedulerObservation(), validSchedulerSpec())
	if err != nil || !observed.Matches || observed.URI != schedulerV2URI || observed.OAuthAccount != runTestSA {
		t.Fatalf("CreateSchedulerJob() = %+v, %v", observed, err)
	}
	want := []string{"scheduler jobs list", "scheduler jobs create", "scheduler jobs list", "scheduler jobs describe"}
	if !slices.Equal(provider.calls, want) {
		t.Fatalf("calls = %q\nwant %q", provider.calls, want)
	}
	// The one write is the fixed trigger: an OAuth token for the wipe account
	// against the exact Run Jobs v2 endpoint, no retries.
	created := `{"name":"projects/example-project/locations/us-central1/jobs/ctrldb-test-wipe-schedule","schedule":"0 20 * * *","timeZone":"UTC","attemptDeadline":"300s","retryConfig":{"retryCount":0},"httpTarget":{"uri":"` +
		schedulerV2URI + `","httpMethod":"POST",` + schedulerOAuth + `}}`
	if len(provider.bodies) != 1 || !sameIAMWriteJSON(provider.bodies[0], []byte(created)) {
		t.Fatalf("create body = %q\nwant %s", provider.bodies, created)
	}
	if strings.Contains(string(provider.bodies[0]), "oidc") || strings.Contains(string(provider.bodies[0]), "/v1/") {
		t.Fatalf("create must not use OIDC or a v1 endpoint: %s", provider.bodies[0])
	}
}

func TestSchedulerVerificationRejectsOIDCWrongEndpointOrForeignIdentity(t *testing.T) {
	tests := map[string]struct {
		response string
		kind     RunFailureKind
	}{
		// The scheduler projection reads only the OAuth token, so an
		// OIDC-authenticated trigger has no OAuth account and cannot verify.
		"oidc token":         {schedulerJSON(schedulerV2URI, `"oidcToken":{"serviceAccountEmail":"`+runTestSA+`"}`), RunFailureVerification},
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
		client := scriptedRunClient(t, &runProvider{schedulerAfterWrite: test.response})
		_, err := client.CreateSchedulerJob(context.Background(), validAuthorization(), validIntent(), desiredResources(), absentSchedulerObservation(), validSchedulerSpec())
		var failure *RunError
		if !errors.As(err, &failure) || failure.Kind() != test.kind || failure.Mutation() != domain.MutationOccurred {
			t.Fatalf("%s: CreateSchedulerJob() error = %v, want %s", name, err, test.kind)
		}
	}
	provider := &runProvider{}
	client := scriptedRunClient(t, provider)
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
	provider.requireNoCalls(t, "a rejected scheduler spec")
}

func TestSchedulerCreateRequiresSealedFreshAbsence(t *testing.T) {
	spec := validSchedulerSpec()

	t.Run("tampered observation", func(t *testing.T) {
		provider := &runProvider{}
		client := scriptedRunClient(t, provider)
		before := absentSchedulerObservation()
		before.Name = "other"
		var failure *RunError
		if _, err := client.CreateSchedulerJob(context.Background(), validAuthorization(), validIntent(), desiredResources(), before, spec); !errors.As(err, &failure) || failure.Kind() != RunFailureUnsealed {
			t.Fatalf("tampered observation error = %v", err)
		}
		provider.requireNoCalls(t, "tampered observation")
	})

	t.Run("tampered match result", func(t *testing.T) {
		provider := &runProvider{}
		client := scriptedRunClient(t, provider)
		before := absentSchedulerObservation()
		before.Matches = !before.Matches
		var failure *RunError
		if _, err := client.CreateSchedulerJob(context.Background(), validAuthorization(), validIntent(), desiredResources(), before, spec); !errors.As(err, &failure) || failure.Kind() != RunFailureUnsealed {
			t.Fatalf("tampered match result error = %v", err)
		}
		provider.requireNoCalls(t, "tampered match result")
	})

	t.Run("preexisting job", func(t *testing.T) {
		provider := &runProvider{scheduler: schedulerJSON(schedulerV2URI, schedulerOAuth)}
		client := scriptedRunClient(t, provider)
		var failure *RunError
		if _, err := client.CreateSchedulerJob(context.Background(), validAuthorization(), validIntent(), desiredResources(), absentSchedulerObservation(), spec); !errors.As(err, &failure) || failure.Kind() != RunFailureDrift {
			t.Fatalf("preexisting job error = %v", err)
		}
		if !slices.Equal(provider.calls, []string{"scheduler jobs list", "scheduler jobs describe"}) {
			t.Fatalf("preexisting scheduler was mutated: %v", provider.calls)
		}
	})

	t.Run("ambiguous create", func(t *testing.T) {
		// The provider creates the trigger but answers the create with an error.
		provider := &runProvider{writeStatus: http.StatusInternalServerError}
		client := scriptedRunClient(t, provider)
		observed, err := client.CreateSchedulerJob(context.Background(), validAuthorization(), validIntent(), desiredResources(), absentSchedulerObservation(), spec)
		var failure *RunError
		if !errors.As(err, &failure) || failure.Kind() != RunFailureProcess || failure.Mutation() != domain.MutationUnknown || !observed.Present || !observed.Matches {
			t.Fatalf("ambiguous create = %+v, %v", observed, err)
		}
		if strings.Count(strings.Join(provider.calls, "\n"), "scheduler jobs create") != 1 {
			t.Fatalf("ambiguous create was retried: %v", provider.calls)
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
	contract := isolation.RunLifetimeContract{
		ProjectID: project, RunID: "run-0a1b",
		Plan:        isolation.PlanIdentity{ID: "plan-0123456789abcdef", Hash: strings.Repeat("b", 64)},
		OperationID: "op-0123456789abcdef", RecordID: "lifetime-0123456789abcdef", RecordGeneration: 3,
		CreatedAt: old, ExpiresAt: old.Add(6 * time.Hour), RevocationWorkflowID: isolation.TestHarnessRevocationWorkflowID,
	}
	fingerprint, err := isolation.RunLifetimeContractFingerprint(contract)
	if err != nil {
		t.Fatal(err)
	}
	description, err := isolation.RunFirewallDescription(fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	records := []cleanup.LifetimeRecord{{Contract: contract, Expected: isolation.OwnershipRecordExpectation{
		RecordID: contract.RecordID, RecordGeneration: contract.RecordGeneration, Revision: fingerprint,
		ObservedAt: runTestNow.Add(-time.Minute), ValidUntil: runTestNow.Add(time.Minute),
	}}}
	inventory := cleanup.Inventory{
		ProjectID: project, Revision: strings.Repeat("1", 64), ObservedAt: runTestNow.Add(-time.Minute), ValidUntil: runTestNow.Add(time.Minute), Exhaustive: true,
		Instances: []cleanup.InstanceObservation{{Identity: identity(isolation.ComputeInstanceKind, isolation.ResourceScopeZone, "us-central1-a", "ctrldb-test-run-0a1b-node"), ProviderID: "1001", Labels: labels, CreatedAt: old}},
		Disks: []cleanup.DiskObservation{
			{Identity: identity(isolation.ComputeDiskKind, isolation.ResourceScopeZone, "us-central1-a", "ctrldb-test-run-0a1b-data"), ProviderID: "2001", Labels: labels, CreatedAt: old},
			{Identity: identity(isolation.ComputeDiskKind, isolation.ResourceScopeRegion, "us-central1", "ctrldb-test-run-0a1b-regional"), ProviderID: "2002", Labels: labels, CreatedAt: old},
		},
		Firewalls: []cleanup.FirewallObservation{{
			Identity:   identity(isolation.ComputeFirewallKind, isolation.ResourceScopeGlobal, "global", "ctrldb-test-run-0a1b-iap-ssh"),
			ProviderID: "3001", Description: description, CreatedAt: old,
		}},
	}
	selection, err := cleanup.Select(cleanup.WipePolicy{ProjectID: project, MaxLifetime: 6 * time.Hour}, isolation.InitialCleanupCapabilities(), inventory, records, runTestNow)
	if err != nil {
		t.Fatalf("Select() error = %v", err)
	}
	return selection
}

func TestWipeDeleterRefusesSealedDeletionsWithoutAnyProcess(t *testing.T) {
	cloud := &wipeComputeFake{t: t, pages: map[string]map[string]string{}}
	client := wipeGoClient(t, cloud, newWipeMetadataFake())
	selection := wipeSelection(t, runTestProject)
	if len(selection.Deletions) != 4 {
		t.Fatal("fixture must cover instances, zonal and regional disks, and firewalls")
	}
	for _, deletion := range selection.Deletions {
		var failure *RunError
		err := client.WipeDeleter().Delete(context.Background(), deletion)
		if !errors.As(err, &failure) || failure.Kind() != RunFailureUnsupported ||
			failure.Mutation() != domain.MutationNotOccurred ||
			!strings.Contains(err.Error(), "authoritative creation evidence unavailable") {
			t.Fatalf("sealed deletion must be blocked: %v", err)
		}
	}
	if cloud.calls != 0 {
		t.Fatalf("blocked deletion invoked provider: %d requests", cloud.calls)
	}
}

func TestWipeDeleterStillRejectsUnsealedAndForeignRequests(t *testing.T) {
	cloud := &wipeComputeFake{t: t, pages: map[string]map[string]string{}}
	client := wipeGoClient(t, cloud, newWipeMetadataFake())
	deleter := client.WipeDeleter()
	selection := wipeSelection(t, runTestProject)
	var failure *RunError
	unsealed := selection.Deletions[0]
	unsealed.Identity.Name = "ctrldb-prod-db-1"
	if err := deleter.Delete(context.Background(), unsealed); !errors.As(err, &failure) || failure.Kind() != RunFailureUnsealed {
		t.Fatalf("modified deletion error = %v", err)
	}
	if err := deleter.Delete(context.Background(), cleanup.Deletion{}); !errors.As(err, &failure) || failure.Kind() != RunFailureUnsealed {
		t.Fatalf("caller-built deletion error = %v", err)
	}
	foreign := wipeSelection(t, "foreign-project-42")
	if err := deleter.Delete(context.Background(), foreign.Deletions[0]); !errors.As(err, &failure) || failure.Kind() != RunFailureCrossProject {
		t.Fatalf("cross-project deletion error = %v", err)
	}
	for _, invalid := range []*WipeDeleter{nil, {}} {
		if err := invalid.Delete(context.Background(), selection.Deletions[0]); !errors.As(err, &failure) || failure.Kind() != RunFailureInvalid {
			t.Fatalf("invalid adapter error = %v", err)
		}
	}
	var missingContext context.Context
	if err := deleter.Delete(missingContext, selection.Deletions[0]); !errors.As(err, &failure) || failure.Kind() != RunFailureInvalid {
		t.Fatalf("nil context error = %v", err)
	}
	if cloud.calls != 0 {
		t.Fatalf("rejected deletion invoked provider: %d requests", cloud.calls)
	}
}

const (
	wipeInstancesJSON = `[{"name":"ctrldb-test-run-0a1b-node","id":"1001","zone":"https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a","creationTimestamp":"2026-09-09T05:00:00.000-07:00","labels":{"managed-by":"ctrldb","environment":"disposable","purpose":"test","run-id":"run-0a1b"},"disks":[{"source":"https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/disks/ctrldb-test-run-0a1b-node"}]},{"name":"billing-web-1","id":"1002","zone":"https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a","creationTimestamp":"2025-01-01T00:00:00.000Z","labels":{"team":"web"},"disks":[]}]`
	wipeDisksJSON     = `[{"name":"ctrldb-test-run-0a1b-node","id":"2001","zone":"https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a","creationTimestamp":"2026-09-09T05:00:00.000-07:00","labels":{"managed-by":"ctrldb","environment":"disposable","purpose":"test","run-id":"run-0a1b"},"users":["https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/instances/ctrldb-test-run-0a1b-node"]}]`
	wipeFirewallsJSON = `[{"name":"ctrldb-test-iap-ssh","id":"3001","creationTimestamp":"2026-09-01T00:00:00.000Z","description":"ctrldb:permanent"},{"name":"default-allow-internal","id":"3002","creationTimestamp":"2024-01-01T00:00:00.000Z"}]`
)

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
	base := "/compute/v1/projects/" + runTestProject
	pages := wipeComputePages()
	cloud := &wipeComputeFake{t: t, pages: pages}
	client := wipeGoClient(t, cloud, newWipeMetadataFake())
	first, err := client.ObserveWipeInventory(context.Background())
	if err != nil {
		t.Fatalf("ObserveWipeInventory() error = %v", err)
	}
	// The same resources listed in another order give the same revision.
	pages[base+"/aggregated/instances"] = map[string]string{"": wipeAggregated("instances", reversedJSONArray(t, wipeInstancesJSON), "")}
	pages[base+"/global/firewalls"] = map[string]string{"": `{"items":` + reversedJSONArray(t, wipeFirewallsJSON) + `}`}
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
	// Every page of all six listings, read only (the fake admits only GETs
	// under the wipe identity): seven requests, then six.
	if cloud.calls != 13 {
		t.Fatalf("inventory requests = %d", cloud.calls)
	}
}

func TestObserveWipeInventoryFailsWholeInventoryOnAnyMissingOrUnsupportedSource(t *testing.T) {
	base := "/compute/v1/projects/" + runTestProject
	pages := wipeComputePages()
	pages[base+"/global/snapshots"][""] = strings.ReplaceAll(pages[base+"/global/snapshots"][""], "prod-nightly-1", "ctrldb-test-run-0a1b-snap")
	client := wipeGoClient(t, &wipeComputeFake{t: t, pages: pages}, newWipeMetadataFake())
	inventory, err := client.ObserveWipeInventory(context.Background())
	if err != nil || len(inventory.Unsupported) != 1 {
		t.Fatalf("unsupported snapshot must be surfaced: %+v, %v", inventory.Unsupported, err)
	}
	if _, err := cleanup.Select(cleanup.WipePolicy{ProjectID: runTestProject, MaxLifetime: 6 * time.Hour}, isolation.InitialCleanupCapabilities(), inventory, nil, runTestNow); !errors.Is(err, cleanup.ErrInventoryRefused) {
		t.Fatalf("selector must refuse an inventory with an unsupported test resource: %v", err)
	}

	zone := "https://compute.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a"
	for name, mutate := range map[string]func(map[string]map[string]string){
		"missing disks page": func(p map[string]map[string]string) { p[base+"/aggregated/disks"][""] = "status:503" },
		"malformed": func(p map[string]map[string]string) {
			p[base+"/aggregated/disks"][""] = `{"items":{"zones/us-central1-a":{"disks":[{"name":`
		},
		"unknown field": func(p map[string]map[string]string) {
			p[base+"/aggregated/disks"][""] = wipeAggregated("disks", `[{"name":"d","zone":"`+zone+`","creationTimestamp":"2026-09-09T05:00:00.000Z","labels":{},"users":[],"sizeGb":"10"}]`, "")
		},
		"cross-project zone": func(p map[string]map[string]string) {
			p[base+"/aggregated/disks"][""] = wipeAggregated("disks", `[{"name":"d","zone":"https://compute.googleapis.com/compute/v1/projects/foreign-project-42/zones/us-central1-a","creationTimestamp":"2026-09-09T05:00:00.000Z","labels":{},"users":[]}]`, "")
		},
		"bad timestamp": func(p map[string]map[string]string) {
			p[base+"/aggregated/disks"][""] = wipeAggregated("disks", `[{"name":"d","zone":"`+zone+`","creationTimestamp":"yesterday","labels":{},"users":[]}]`, "")
		},
		"foreign attached disk": func(p map[string]map[string]string) {
			p[base+"/aggregated/instances"][""] = strings.Replace(p[base+"/aggregated/instances"][""],
				"projects/example-project/zones/us-central1-a/disks/ctrldb-test-run-0a1b-node",
				"projects/foreign-project-42/zones/us-central1-a/disks/ctrldb-test-run-0a1b-node", 1)
		},
		"foreign disk user": func(p map[string]map[string]string) {
			p[base+"/aggregated/disks"][""] = wipeAggregated("disks", strings.Replace(wipeDisksJSON,
				"projects/example-project/zones/us-central1-a/instances/ctrldb-test-run-0a1b-node",
				"projects/foreign-project-42/zones/us-central1-a/instances/ctrldb-test-run-0a1b-node", 1), "")
		},
	} {
		pages := wipeComputePages()
		mutate(pages)
		client := wipeGoClient(t, &wipeComputeFake{t: t, pages: pages}, newWipeMetadataFake())
		if _, err := client.ObserveWipeInventory(context.Background()); !errors.Is(err, ErrRunRejected) {
			t.Fatalf("%s: ObserveWipeInventory() error = %v", name, err)
		}
	}
}

func TestObserveWipeInventoryRejectsNonUTCClockBeforeAnyRead(t *testing.T) {
	cloud := &wipeComputeFake{t: t, pages: wipeComputePages()}
	client := wipeGoClient(t, cloud, newWipeMetadataFake())
	client.clock = func() time.Time { return runTestNow.In(time.FixedZone("non-utc", 3600)) }
	var failure *RunError
	if _, err := client.ObserveWipeInventory(context.Background()); !errors.As(err, &failure) || failure.Kind() != RunFailureInvalid {
		t.Fatalf("ObserveWipeInventory() error = %v", err)
	}
	if cloud.calls != 0 {
		t.Fatalf("invalid clock ran inventory reads: %d", cloud.calls)
	}
}
