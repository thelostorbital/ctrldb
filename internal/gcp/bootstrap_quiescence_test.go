// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

const terminalExecutionActivity = `[{"metadata":{"name":"ctrldb-test-wipe-abcde","namespace":"123456789","uid":"01234567-89ab-cdef-0123-456789abcdef","generation":1,"labels":{"run.googleapis.com/job":"ctrldb-test-wipe"}},"status":{"observedGeneration":1,"runningCount":0,"completionTime":"2026-09-09T19:00:00Z","conditions":[{"type":"Completed","status":"True"}]}}]`

func TestBootstrapExecutionActivityRejectsUnknownAndForeignStates(t *testing.T) {
	for _, test := range []struct {
		name, encoded      string
		terminal, rejected bool
	}{
		{"empty", "[]", true, false},
		{"complete", terminalExecutionActivity, true, false},
		{"running", strings.Replace(terminalExecutionActivity, `"runningCount":0`, `"runningCount":1`, 1), false, false},
		{"failed", strings.Replace(terminalExecutionActivity, `"status":"True"`, `"status":"False"`, 1), false, false},
		{"unobserved", strings.Replace(terminalExecutionActivity, `"observedGeneration":1`, `"observedGeneration":0`, 1), false, false},
		{"missing completion", strings.Replace(terminalExecutionActivity, `"completionTime":"2026-09-09T19:00:00Z"`, `"completionTime":""`, 1), false, false},
		{"foreign project", strings.Replace(terminalExecutionActivity, "123456789", "987654321", 1), false, true},
		{"foreign job", strings.Replace(terminalExecutionActivity, `"run.googleapis.com/job":"ctrldb-test-wipe"`, `"run.googleapis.com/job":"foreign-job"`, 1), false, true},
		{"future", strings.Replace(terminalExecutionActivity, "2026-09-09T19:00:00Z", "2027-09-09T19:00:00Z", 1), false, true},
		{"null", "null", false, true},
		{"partial page envelope", `{ "items": [], "continue": "more" }`, false, true},
		{"unknown field", strings.Replace(terminalExecutionActivity, `"runningCount":0`, `"extra":true,"runningCount":0`, 1), false, true},
		{"duplicate field", strings.Replace(terminalExecutionActivity, `"runningCount":0`, `"runningCount":1,"runningCount":0`, 1), false, true},
		{"duplicate entry", terminalExecutionActivity[:len(terminalExecutionActivity)-1] + "," + terminalExecutionActivity[1:], false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			terminal, err := bootstrapExecutionsTerminal([]byte(test.encoded), "example-project", "123456789", "ctrldb-test-wipe", runTestNow)
			if terminal != test.terminal || (err != nil) != test.rejected {
				t.Fatalf("terminal=%v err=%v", terminal, err)
			}
		})
	}
}

func TestBootstrapActivityUsesCompleteExplicitReadPath(t *testing.T) {
	for _, fault := range []string{"none", "active global", "active region", "active zone", "null compute", "denied compute", "denied executions", "unknown executions"} {
		t.Run(fault, func(t *testing.T) {
			client, sdk := testReadClient(t, "quiescence", 5*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0o700); err != nil {
				t.Fatal(err)
			}
			pending := []string{"[]", "[]", "[]"}
			switch fault {
			case "active global":
				pending[0] = `[{"id":"101","status":"RUNNING"}]`
			case "active region":
				pending[1] = `[{"id":"102","status":"PENDING"}]`
			case "active zone":
				pending[2] = `[{"id":"103","status":"RUNNING"}]`
			case "null compute":
				pending[0] = "null"
			}
			scriptResponseSequence(t, sdk, "compute_operations_list", pending...)
			if fault == "denied compute" {
				scriptResponse(t, sdk, "compute_operations_list.1", "", 1)
			}
			executions, exitCode := "[]", 0
			if fault == "denied executions" {
				exitCode = 1
			}
			if fault == "unknown executions" {
				executions = "null"
			}
			scriptResponse(t, sdk, "run_jobs_executions_list", executions, exitCode)
			observed, err := client.ObserveBootstrapActivity(context.Background(), validHarnessReadRequest(t))
			wantUnknown := strings.HasPrefix(fault, "denied") || fault == "null compute" || fault == "unknown executions"
			if wantUnknown {
				if err == nil || observed.Sealed() {
					t.Fatal("unknown activity sealed")
				}
				return
			}
			if err != nil || !observed.Sealed() || observed.Quiescent != (fault == "none") {
				t.Fatalf("activity=%+v err=%v", observed, err)
			}
			changed := observed
			changed.Project = "foreign-project"
			if changed.Sealed() {
				t.Fatal("retargeted observation sealed")
			}
			for _, command := range commandLog(t, sdk) {
				for _, forbidden := range []string{"--limit", "--page-size", " create ", " delete ", " update ", " execute ", "print-access-token"} {
					if strings.Contains(command, forbidden) {
						t.Fatalf("forbidden command: %s", command)
					}
				}
				// Every emulated call is recorded with the fixture account; a
				// project, where the request names one, must be the target.
				if !strings.HasPrefix(command, "version ") && !strings.HasPrefix(command, "info ") &&
					(!strings.Contains(command, "--account=operator@example.invalid") ||
						strings.Contains(command, "--project=") && !strings.Contains(command, "--project=example-project")) {
					t.Fatalf("implicit identity: %s", command)
				}
			}
			// The official requests carry the project in the path, the
			// project query or the quota header rather than an argv flag:
			// each provider request names the target project (by ID, and
			// possibly also by number) and no other.
			emulation, ok := client.googleIdentity.base.(*gcloudEmulation)
			if !ok {
				t.Fatal("client is not on the emulated official boundary")
			}
			for _, request := range emulation.sent() {
				if request.URL.Host == "www.googleapis.com" {
					continue // the account confirmation names no project
				}
				named := map[string]bool{}
				if header := request.Header.Get("X-Goog-User-Project"); header != "" {
					named[header] = true
				}
				if project := request.URL.Query().Get("project"); project != "" {
					named[project] = true
				}
				for _, match := range regexp.MustCompile(`/(?:projects|namespaces)/([^/:]+)`).FindAllStringSubmatch(request.URL.Path, -1) {
					named[match[1]] = true
				}
				delete(named, "123456789") // the target's project number
				if len(named) != 1 || !named["example-project"] {
					t.Fatalf("request not scoped to the target project: %s %s %v", request.Method, request.URL, named)
				}
			}
		})
	}
}

func TestBootstrapActivityOfficialProjectRead(t *testing.T) {
	for _, test := range []struct {
		status       int
		active, item string
	}{
		{200, "", ""}, {403, "", ""}, {200, "/global/", `{}`}, {200, "/regions/", `{"status":"DONE"}`}, {200, "/zones/", `{"id":"123","status":"RUNNING"}`},
	} {
		status := test.status
		t.Run(fmt.Sprint(status)+test.active, func(t *testing.T) {
			client, sdk := testReadClient(t, "quiescence", 5*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			reader, counts := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "example.com", "example.invalid"), identityProjectFixture, 200)
			serviceCalls := servicePagesFixture(t, reader, []string{`{"services":[` + googleServiceItem("compute.googleapis.com") + `,` + googleServiceItem("iam.googleapis.com") + `]}`}, nil)
			regionPagesFixture(t, reader, []string{`{"items":[` + googleRegionItem("us-central1", "UP") + `,` + googleRegionItem("us-east1", "UP") + `]}`}, nil)
			zonePagesFixture(t, reader, []string{`{"items":[` + googleZoneItem("us-central1-a", "UP") + `,` + googleZoneItem("us-east1-b", "DOWN") + `]}`}, nil)
			machinePagesFixture(t, reader, []string{`{"items":[` + googleMachineItem("e2-standard-2") + `]}`}, nil)
			networkPagesFixture(t, reader, []string{`{}`}, nil)
			subnetPagesFixture(t, reader, []string{`{}`}, nil)
			routerPagesFixture(t, reader, []string{`{}`}, nil)
			firewallPagesFixture(t, reader, []string{`{}`}, nil)
			instancePagesFixture(t, reader, []string{`{}`}, nil)
			diskPagesFixture(t, reader, []string{`{}`}, nil)
			snapshotPagesFixture(t, reader, []string{`{}`}, nil)
			addressPagesFixture(t, reader, []string{`{}`}, nil)
			resourcePolicyPagesFixture(t, reader, []string{`{}`}, nil)
			serviceAccountPagesFixture(t, reader, []string{`{}`}, nil)
			rolePagesFixture(t, reader, []string{`{}`}, nil)
			bucketCalls := bucketPagesFixture(t, reader, []string{`{"items":[` + googleBucketItem("example-project-ctrldb-state") + `]}`}, nil)
			secretCalls := secretPagesFixture(t, reader, []string{`{"secrets":[` + googleSecretItem("ctrldb-test-run-secret") + `]}`}, nil)
			runCalls := runJobPagesFixture(t, reader, []string{`{"items":[` + googleRunJobItem("ctrldb-test-wipe") + `]}`}, nil)
			executionItem := strings.Replace(terminalExecutionActivity[1:len(terminalExecutionActivity)-1], `"metadata":{`, `"metadata":{"creationTimestamp":"2026-09-09T18:00:00Z",`, 1)
			executionCalls := runExecutionPagesFixture(t, reader, []string{`{"items":[` + executionItem + `]}`}, nil, "ctrldb-test-wipe")
			schedulerCalls := schedulerJobPagesFixture(t, reader, []string{`{"jobs":[` + googleSchedulerJobItem("ctrldb-test-wipe-schedule") + `]}`}, nil)
			projectGuardObserved := false
			operations := 0
			operationBase := reader.base
			reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "compute.googleapis.com" && strings.HasSuffix(req.URL.Path, "/operations") {
					if !projectGuardObserved {
						t.Fatal("operation read preceded final project guard")
					}
					operations++
					body := `{}`
					if test.active != "" && strings.Contains(req.URL.Path, test.active) {
						body = `{"items":[` + test.item + `]}`
					}
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
				}
				return operationBase.RoundTrip(req)
			})
			base := reader.base
			reader.base = identityRoundTripFunc(func(request *http.Request) (*http.Response, error) {
				response, err := base.RoundTrip(request)
				if err == nil && request.URL.Host == "cloudresourcemanager.googleapis.com" && *serviceCalls == 1 && *schedulerCalls == 1 && !projectGuardObserved {
					projectGuardObserved = true
					response.StatusCode = status
				}
				return response, err
			})
			client.googleIdentity = reader
			client.clock = runTestClock
			// A legacy project call must fail rather than conceal bad dispatch.
			scriptResponse(t, sdk, "projects_describe", "", 1)
			scriptResponseSequence(t, sdk, "compute_operations_list", "[]", "[]", "[]")
			scriptResponse(t, sdk, "run_jobs_executions_list", "", 1)
			value, err := client.ObserveBootstrapActivity(context.Background(), validHarnessReadRequest(t))
			if status == 200 {
				if err != nil || !value.Sealed() || value.Quiescent != (test.active == "") {
					t.Fatalf("activity=%+v err=%v", value, err)
				}
			} else if err == nil || value.Sealed() {
				t.Fatal("failed project read sealed activity")
			}
			// The execution reader also independently verifies project identity.
			wantProject, wantOperations, wantExecutions := 25, 3, 1
			if status != 200 {
				wantProject, wantOperations, wantExecutions = 21, 0, 0
			}
			if !projectGuardObserved || *serviceCalls != 1 || *bucketCalls != 1 || *secretCalls != 1 || *runCalls != 1 || *schedulerCalls != 1 {
				t.Fatal("native preflight or final project guard missing")
			}
			if counts[2] != wantProject || operations != wantOperations || *executionCalls != wantExecutions {
				t.Fatalf("project calls=%d operations=%d", counts[2], operations)
			}
			for _, command := range commandLog(t, sdk) {
				if strings.HasPrefix(command, "run jobs executions ") {
					t.Fatal("legacy execution API dispatched")
				}
				if strings.HasPrefix(command, "projects describe ") || strings.HasPrefix(command, "services list ") || strings.HasPrefix(command, "compute regions list ") || strings.HasPrefix(command, "compute zones list ") || strings.HasPrefix(command, "compute machine-types list ") || strings.HasPrefix(command, "compute networks list ") || strings.HasPrefix(command, "compute networks subnets list ") || strings.HasPrefix(command, "compute routers list ") || strings.HasPrefix(command, "compute firewall-rules list ") || strings.HasPrefix(command, "compute instances list ") || strings.HasPrefix(command, "compute disks list ") || strings.HasPrefix(command, "compute snapshots list ") || strings.HasPrefix(command, "compute addresses list ") || strings.HasPrefix(command, "compute resource-policies list ") || strings.HasPrefix(command, "compute operations list ") || strings.HasPrefix(command, "iam service-accounts list ") || strings.HasPrefix(command, "iam roles list ") || strings.HasPrefix(command, "storage buckets list ") || strings.HasPrefix(command, "secrets list ") || strings.HasPrefix(command, "run jobs list ") || strings.HasPrefix(command, "scheduler jobs list ") {
					t.Fatal("legacy project/service API dispatched")
				}
				if status != 200 && (strings.HasPrefix(command, "compute operations ") || strings.HasPrefix(command, "run jobs executions ")) {
					t.Fatal("continued after failed project identity")
				}
			}
		})
	}
}

func TestBootstrapProjectOfficialReuseAndFreshness(t *testing.T) {
	reader, counts := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	now := runTestNow
	client := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: func() time.Time { return now }}
	client.reuseIdentities()
	target := commandContext{account: "operator@example.com", project: "example-project"}
	read := func(ctx context.Context, want int) {
		t.Helper()
		raw, err := client.bootstrapProject(ctx, target)
		if err != nil {
			t.Fatal(err)
		}
		if number, err := verifiedProjectNumber(raw, target.project); err != nil || number != "123456789" {
			t.Fatal("project representation changed")
		}
		if counts[2] != want {
			t.Fatalf("project calls=%d want=%d", counts[2], want)
		}
	}
	read(context.Background(), 1)
	read(context.Background(), 1)
	read(withFreshReads(context.Background()), 2)
	read(context.Background(), 2)
	now = now.Add(readDedupWindow)
	read(context.Background(), 3)
	noteProviderMutation("identity")
	read(context.Background(), 4)
	noteProviderMutation("lock")
	read(context.Background(), 4)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.bootstrapProject(ctx, target); err == nil || counts[2] != 4 {
		t.Fatal("canceled read reused or dispatched")
	}
	read(context.Background(), 5)
}

func TestBootstrapProjectOfficialDeadlineAndRejection(t *testing.T) {
	for _, fault := range []string{"denied", "malformed", "deadline"} {
		t.Run(fault, func(t *testing.T) {
			project, status := identityProjectFixture, 200
			if fault == "denied" {
				status = 403
			}
			if fault == "malformed" {
				project = strings.Replace(project, "123456789", "0123456789", 1)
			}
			reader, counts := identityReaderFixture(t, identityUserFixture, project, status)
			if fault == "deadline" {
				base := reader.base
				reader.base = identityRoundTripFunc(func(request *http.Request) (*http.Response, error) {
					if request.URL.Host == "cloudresourcemanager.googleapis.com" {
						<-request.Context().Done()
						return nil, request.Context().Err()
					}
					return base.RoundTrip(request)
				})
			}
			client := &ReadClient{googleIdentity: reader, commandTimeout: 100 * time.Millisecond, clock: runTestClock}
			client.reuseIdentities()
			// A second rejected read must dispatch again, never reuse failure.
			for range 2 {
				raw, err := client.bootstrapProject(context.Background(), commandContext{account: "operator@example.com", project: "example-project"})
				if err == nil || len(raw) != 0 {
					t.Fatal("failed observation returned evidence")
				}
			}
			if fault != "deadline" && counts[2] != 2 {
				t.Fatal("failed observation reused or retried", counts[2])
			}
		})
	}
}
