// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

const (
	runAPIJobs      = "/apis/run.googleapis.com/v1/namespaces/example-project/jobs"
	runAPIJob       = runAPIJobs + "/ctrldb-test-wipe"
	runAPIExecution = "/apis/run.googleapis.com/v1/namespaces/example-project/executions/ctrldb-test-wipe-x7k2p"
	schedulerAPI    = "/v1/projects/example-project/locations/us-central1/jobs"
)

// runAPIFake is the regional Cloud Run v1 and Cloud Scheduler v1 provider.
type runAPIFake struct {
	t          *testing.T
	job        map[string]any
	scheduler  map[string]any
	ready      string
	completed  string
	writes     []string
	bodies     [][]byte
	polls      int
	executions int
}

func runAPIJobDocument(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var document map[string]any
	if json.Unmarshal(body, &document) != nil {
		t.Fatal("job body")
	}
	metadata := document["metadata"].(map[string]any)
	metadata["uid"], metadata["generation"], metadata["resourceVersion"] = runTestJobUID, 1, "AAAA"
	metadata["selfLink"] = runAPIJob
	document["status"] = map[string]any{"observedGeneration": 1, "conditions": []any{map[string]any{"type": "Ready", "status": "True"}}}
	return document
}

func (f *runAPIFake) respond(req *http.Request, status int, body any) (*http.Response, error) {
	raw, _ := json.Marshal(body)
	if text, ok := body.(string); ok {
		raw = []byte(text)
	}
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(string(raw))), Request: req}, nil
}

func (f *runAPIFake) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Header.Get("X-Goog-User-Project") != runTestProject || !strings.HasPrefix(req.Header.Get("Authorization"), "Bearer ") {
		f.t.Errorf("unbound provider request %s %s", req.Method, req.URL)
	}
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
	}
	if req.Method != http.MethodGet {
		f.writes = append(f.writes, req.Method+" "+req.URL.Path)
		f.bodies = append(f.bodies, body)
	}
	switch req.URL.Host + " " + req.Method + " " + req.URL.Path {
	case "us-central1-run.googleapis.com GET " + runAPIJobs:
		items := []any{map[string]any{"metadata": map[string]any{"name": "other-job", "uid": "11111111-2222-3333-4444-555555555555"}}}
		if f.job != nil {
			items = append(items, map[string]any{"metadata": map[string]any{"name": runTestJob, "uid": runTestJobUID}})
		}
		return f.respond(req, 200, map[string]any{"items": items})
	case "us-central1-run.googleapis.com GET " + runAPIJob:
		if f.job == nil {
			return f.respond(req, 404, `{"error":{"code":404}}`)
		}
		f.polls++
		if f.ready != "" && f.polls == 1 {
			pending := map[string]any{}
			raw, _ := json.Marshal(f.job)
			_ = json.Unmarshal(raw, &pending)
			pending["status"] = map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "Unknown"}}}
			return f.respond(req, 200, pending)
		}
		if f.ready == "False" {
			f.job["status"] = map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "False"}}}
		}
		return f.respond(req, 200, f.job)
	case "us-central1-run.googleapis.com POST " + runAPIJobs:
		f.job = runAPIJobDocument(f.t, body)
		return f.respond(req, 200, f.job)
	case "us-central1-run.googleapis.com PUT " + runAPIJob:
		var replaced map[string]any
		_ = json.Unmarshal(body, &replaced)
		replaced["status"] = f.job["status"]
		f.job = replaced
		return f.respond(req, 200, f.job)
	case "us-central1-run.googleapis.com POST " + runAPIJob + ":run":
		return f.respond(req, 200, map[string]any{"metadata": map[string]any{"name": "ctrldb-test-wipe-x7k2p", "namespace": runTestProject}})
	case "us-central1-run.googleapis.com GET " + runAPIExecution:
		f.executions++
		status := map[string]any{"observedGeneration": 1, "runningCount": 1}
		if f.executions > 1 {
			status = map[string]any{"observedGeneration": 1, "succeededCount": 1, "startTime": "2026-09-09T20:00:01Z", "completionTime": "2026-09-09T20:01:00Z",
				"conditions": []any{map[string]any{"type": "Completed", "status": f.completed, "message": "provider text never crosses"}}}
		}
		return f.respond(req, 200, map[string]any{"apiVersion": "run.googleapis.com/v1", "kind": "Execution",
			"metadata": map[string]any{"name": "ctrldb-test-wipe-x7k2p", "uid": "abcdef01-2345-6789-abcd-ef0123456789", "generation": 1, "labels": map[string]any{"run.googleapis.com/job": runTestJob}},
			"spec":     map[string]any{"taskCount": 1, "parallelism": 1}, "status": status})
	case "cloudscheduler.googleapis.com GET " + schedulerAPI:
		jobs := []any{map[string]any{"name": schedulerAPI[4:] + "/unrelated"}}
		if f.scheduler != nil {
			jobs = append(jobs, map[string]any{"name": f.scheduler["name"]})
		}
		return f.respond(req, 200, map[string]any{"jobs": jobs})
	case "cloudscheduler.googleapis.com GET " + schedulerAPI + "/ctrldb-test-wipe-schedule":
		if f.scheduler == nil {
			return f.respond(req, 404, `{"error":{"code":404}}`)
		}
		return f.respond(req, 200, f.scheduler)
	case "cloudscheduler.googleapis.com POST " + schedulerAPI:
		_ = json.Unmarshal(body, &f.scheduler)
		f.scheduler["state"], f.scheduler["userUpdateTime"] = "ENABLED", "2026-09-09T20:00:00Z"
		delete(f.scheduler["retryConfig"].(map[string]any), "retryCount") // the provider omits the zero count
		f.scheduler["retryConfig"].(map[string]any)["maxDoublings"] = 5
		return f.respond(req, 200, f.scheduler)
	}
	f.t.Errorf("unexpected provider request %s %s", req.Method, req.URL)
	return nil, errors.New("unbound")
}

func googleRunClient(t *testing.T, fake *runAPIFake) (*RunClient, string) {
	t.Helper()
	saved := runBootstrapPollInterval
	runBootstrapPollInterval = time.Millisecond
	t.Cleanup(func() { runBootstrapPollInterval = saved })
	client, sdkConfig := testRunClient(t)
	r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", runTestAccount), identityProjectFixture, 200)
	base := r.base
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "us-central1-run.googleapis.com" || req.URL.Host == "cloudscheduler.googleapis.com" {
			return fake.RoundTrip(req)
		}
		return base.RoundTrip(req)
	})
	client.googleIdentity = r
	return client, sdkConfig
}

func TestGoogleRunJobProjectionEqualsSDKProjection(t *testing.T) {
	spec := validJobSpec()
	created, _ := runJobExpectedCreate(runTestProject, spec, "abc")
	api := runAPIJobDocument(t, created)
	api["kind"], api["apiVersion"] = "Job", "run.googleapis.com/v1"
	raw, _ := json.Marshal(api)
	got, err := gcloudProjection(raw, runJobFormat, "metadata.generation", "spec.template.spec.template.spec.timeoutSeconds")
	if err != nil || !sameIAMWriteJSON(got, []byte(jobJSON(runTestImage, spec.Args, 1, 1))) {
		t.Fatalf("projection = %s, %v\nwant %s", got, err, jobJSON(runTestImage, spec.Args, 1, 1))
	}
	if _, err := gcloudProjection([]byte(strings.Replace(string(raw), `"timeoutSeconds":"180"`, `"timeoutSeconds":"0180"`, 1)), runJobFormat, "spec.template.spec.template.spec.timeoutSeconds"); err == nil {
		t.Fatal("noncanonical integer accepted")
	}
}

func TestGoogleRunJobCreateUpdateAndObserve(t *testing.T) {
	fake := &runAPIFake{t: t, ready: "True"}
	client, sdkConfig := googleRunClient(t, fake)
	spec := validJobSpec()
	ctx := context.Background()
	before, err := client.ObserveJobForBootstrap(ctx, spec)
	if err != nil || before.Present {
		t.Fatal("absent observation", err)
	}
	created, err := client.CreateJob(ctx, validAuthorization(), validIntent(), desiredResources()[0], before, spec)
	if err != nil || !created.Present || !created.Matches || created.ProviderID != runTestJobUID {
		t.Fatalf("CreateJob() = %+v, %v", created, err)
	}
	var sent map[string]any
	if len(fake.writes) != 1 || fake.writes[0] != "POST "+runAPIJobs || json.Unmarshal(fake.bodies[0], &sent) != nil {
		t.Fatal("create request", fake.writes)
	}
	task := sent["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	if task["maxRetries"] != float64(0) || task["timeoutSeconds"] != "180" || task["serviceAccountName"] != runTestSA {
		t.Fatal("create body lost the explicit task contract", string(fake.bodies[0]))
	}
	if fake.polls < 2 {
		t.Fatal("create did not wait for readiness", fake.polls)
	}
	// Update replaces the job as read, with only the managed fields set.
	fake.polls, fake.ready = 0, ""
	fake.job["metadata"].(map[string]any)["annotations"] = map[string]any{runJobBreakglass: "true", "run.googleapis.com/operation-id": "keep"}
	updated, err := client.UpdateJob(ctx, validAuthorization(), validIntent(), desiredResources()[0], created, spec)
	if err != nil || !updated.Matches || updated.ProviderID != runTestJobUID || len(fake.writes) != 2 || fake.writes[1] != "PUT "+runAPIJob {
		t.Fatalf("UpdateJob() = %+v, %v, %v", updated, err, fake.writes)
	}
	var replaced map[string]any
	_ = json.Unmarshal(fake.bodies[1], &replaced)
	annotations := replaced["metadata"].(map[string]any)["annotations"].(map[string]any)
	if annotations[runJobBreakglass] != nil || annotations["run.googleapis.com/operation-id"] != "keep" || replaced["metadata"].(map[string]any)["resourceVersion"] != "AAAA" {
		t.Fatal("replacement changed unmanaged fields", string(fake.bodies[1]))
	}
	if log := commandLog(t, sdkConfig); len(log) != 0 {
		t.Fatal("SDK command dispatched", log)
	}
}

func TestGoogleRunJobWritesFailClosed(t *testing.T) {
	for _, fault := range []string{"not ready", "unknown field"} {
		t.Run(fault, func(t *testing.T) {
			fake := &runAPIFake{t: t}
			client, _ := googleRunClient(t, fake)
			spec := validJobSpec()
			ctx := context.Background()
			if fault == "not ready" {
				fake.ready = "False"
				_, err := client.CreateJob(ctx, validAuthorization(), validIntent(), desiredResources()[0], absentJobObservation(), spec)
				var failure *RunError
				if !errors.As(err, &failure) || len(fake.writes) != 1 {
					t.Fatal("failed readiness accepted", err)
				}
				return
			}
			created, _ := runJobExpectedCreate(runTestProject, spec, "abc")
			fake.job = runAPIJobDocument(t, created)
			fake.job["spec"].(map[string]any)["futureJobSetting"] = map[string]any{"enabled": true}
			before, err := client.ObserveJobForBootstrap(ctx, spec)
			if err != nil || !before.Present {
				t.Fatal(err)
			}
			if _, err := client.UpdateJob(ctx, validAuthorization(), validIntent(), desiredResources()[0], before, spec); err == nil || len(fake.writes) != 0 {
				t.Fatal("replacement that would erase a field was sent", err, fake.writes)
			}
		})
	}
}

func TestGoogleRunJobExecuteWaitsForCompletion(t *testing.T) {
	for _, completed := range []string{"True", "False"} {
		fake := &runAPIFake{t: t, completed: completed}
		client, _ := googleRunClient(t, fake)
		raw, err := client.googleRun(context.Background(), schemaRunJobExecute, func(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
			return client.googleIdentity.runJobExecute(ctx, target, runTestRegion, runTestJob)
		})
		if completed == "False" {
			if err == nil || len(fake.writes) != 1 {
				t.Fatal("failed execution accepted", err)
			}
			continue
		}
		if err != nil || fake.executions != 2 || len(fake.writes) != 1 || fake.writes[0] != "POST "+runAPIJob+":run" || !sameIAMWriteJSON(fake.bodies[0], []byte("{}")) {
			t.Fatal("execution request or wait changed", err, fake.writes)
		}
		observed, err := parseRunExecution(raw)
		if err != nil || observed.SucceededCount != 1 || strings.Contains(string(raw), "provider text") {
			t.Fatal("execution projection", err, string(raw))
		}
	}
}

func TestGoogleSchedulerCreateAndObserve(t *testing.T) {
	fake := &runAPIFake{t: t}
	client, sdkConfig := googleRunClient(t, fake)
	spec := validSchedulerSpec()
	ctx := context.Background()
	before, err := client.ObserveSchedulerForBootstrap(ctx, spec)
	if err != nil || before.Present {
		t.Fatal("absent scheduler", err)
	}
	observed, err := client.CreateSchedulerJob(ctx, validAuthorization(), validIntent(), desiredResources(), before, spec)
	if err != nil || !observed.Matches || observed.URI != schedulerV2URI || observed.OAuthAccount != runTestSA || observed.State != "ENABLED" {
		t.Fatalf("CreateSchedulerJob() = %+v, %v", observed, err)
	}
	want := `{"name":"projects/example-project/locations/us-central1/jobs/ctrldb-test-wipe-schedule","schedule":"0 20 * * *","timeZone":"UTC","attemptDeadline":"300s","retryConfig":{"retryCount":0},"httpTarget":{"uri":"` +
		schedulerV2URI + `","httpMethod":"POST","oauthToken":{"serviceAccountEmail":"` + runTestSA + `","scope":"https://www.googleapis.com/auth/cloud-platform"}}}`
	if len(fake.writes) != 1 || !sameIAMWriteJSON(fake.bodies[0], []byte(want)) {
		t.Fatal("scheduler create body", string(fake.bodies[0]))
	}
	if log := commandLog(t, sdkConfig); len(log) != 0 {
		t.Fatal("SDK command dispatched", log)
	}
}
