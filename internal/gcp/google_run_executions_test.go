// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func runExecutionTarget() googleRunExecutionsTarget {
	return googleRunExecutionsTarget{googleIdentityTarget{"operator@example.com", "example-project", "123456789"}, "us-central1", "example-job"}
}

func runExecutionPagesFixture(t *testing.T, reader *googleIdentityReader, pages []string, statuses []int, job string) *int {
	t.Helper()
	base, calls := reader.base, new(int)
	reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "us-central1-run.googleapis.com" || !strings.HasSuffix(req.URL.Path, "/executions") {
			return base.RoundTrip(req)
		}
		index := *calls
		*calls++
		q := req.URL.Query()
		if req.Method != "GET" || req.URL.Path != "/apis/run.googleapis.com/v1/namespaces/example-project/executions" || req.Header.Get("X-Goog-User-Project") != "example-project" || req.Header.Get("Authorization") != "Bearer fictional-access" || q.Get("fields") != googleRunExecutionsProjection || q.Get("labelSelector") != "run.googleapis.com/job = "+job || q.Get("limit") != "100" {
			t.Fatal("incorrect execution list request")
		}
		if index >= len(pages) {
			t.Fatal("unexpected execution retry/page")
		}
		status := 200
		if index < len(statuses) {
			status = statuses[index]
		}
		return inheritedRoleHTTPResponse(req, pages[index], status), nil
	})
	return calls
}

func TestGoogleRunExecutionsSDKCompatibility(t *testing.T) {
	raw, err := os.ReadFile("testdata/bootstrap_execution_sdk_compatibility.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Cases []struct {
			Name     string          `json:"name"`
			Input    json.RawMessage `json:"input"`
			Expected json.RawMessage `json:"expected"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	for _, test := range fixture.Cases {
		t.Run(test.Name, func(t *testing.T) {
			reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			pages := []string{`{"items":` + string(test.Input) + `}`}
			var inputs []json.RawMessage
			if err := json.Unmarshal(test.Input, &inputs); err != nil {
				t.Fatal(err)
			}
			if len(inputs) == 2 {
				pages = []string{`{"items":[` + string(inputs[0]) + `],"metadata":{"continue":"next"}}`, `{"items":[` + string(inputs[1]) + `]}`}
			}
			calls := runExecutionPagesFixture(t, reader, pages, nil, "example-job")
			got, err := reader.runExecutions(context.Background(), runExecutionTarget())
			if err != nil || *calls != len(pages) {
				t.Fatal("native execution read failed", err)
			}
			// Compact preserves int64 precision and SDK sorted object keys.
			var wantRows []json.RawMessage
			if err := json.Unmarshal(test.Expected, &wantRows); err != nil {
				t.Fatal(err)
			}
			want, _ := json.Marshal(wantRows)
			if string(got) != string(want) {
				t.Fatalf("SDK projection changed\ngot %s\nwant %s", got, want)
			}
			gotHash, _ := iamHashCanonical([]json.RawMessage{got})
			wantHash, _ := iamHashCanonical([]json.RawMessage{test.Expected})
			if gotHash != wantHash {
				t.Fatal("canonical evidence hash changed")
			}
		})
	}
}

func TestGoogleRunExecutionsPaginationAndRejection(t *testing.T) {
	for _, test := range []struct {
		name     string
		pages    []string
		statuses []int
		valid    bool
	}{
		{"empty", []string{`{}`}, nil, true},
		{"empty pages", []string{`{"metadata":{"continue":"next"}}`, `{"items":[]}`}, nil, true},
		{"cycle", []string{`{"metadata":{"continue":"next"}}`, `{"metadata":{"continue":"next"}}`}, nil, false},
		{"denied", []string{`{"error":{"message":"sensitive"}}`}, []int{403}, false},
		{"absent", []string{`{}`}, []int{404}, false},
		{"quota", []string{`{}`}, []int{429}, false},
		{"transient", []string{`{}`}, []int{503}, false},
		{"late failure", []string{`{"metadata":{"continue":"next"}}`, `{}`}, []int{200, 403}, false},
		{"unreachable", []string{`{"unreachable":["us-central1"]}`}, nil, false},
		{"null page", []string{`null`}, nil, false},
		{"null list", []string{`{"items":null}`}, nil, false},
		{"null row", []string{`{"items":[null]}`}, nil, false},
		{"null token", []string{`{"metadata":{"continue":null}}`}, nil, false},
		{"alias", []string{`{"Items":[]}`}, nil, false},
		{"unknown", []string{`{"warning":{}}`}, nil, false},
		{"duplicate", []string{`{"items":[],"items":[]}`}, nil, false},
		{"trailing", []string{`{} {}`}, nil, false},
		{"oversized", []string{strings.Repeat(" ", int(readStdoutLimit)+1)}, nil, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			calls := runExecutionPagesFixture(t, reader, test.pages, test.statuses, "example-job")
			base := reader.base
			reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if strings.HasSuffix(req.URL.Path, "/executions") && *calls == 1 && req.URL.Query().Get("continue") != "next" {
					t.Fatal("lost continuation")
				}
				return base.RoundTrip(req)
			})
			got, err := reader.runExecutions(context.Background(), runExecutionTarget())
			if (err == nil) != test.valid || *calls != len(test.pages) || err != nil && (len(got) != 0 || strings.Contains(err.Error(), "sensitive")) {
				t.Fatalf("execution evidence/retry: %s %v calls=%d", got, err, *calls)
			}
		})
	}
}

func TestGoogleRunExecutionsCacheAndFreshness(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	calls := runExecutionPagesFixture(t, r, []string{`{}`, `{}`, `{}`, `{}`, `{}`, `{}`}, nil, "example-job")
	now := runTestNow
	c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: func() time.Time { return now }}
	c.reuseIdentities()
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", region: "us-central1"}
	check := func(ctx context.Context, want int) {
		t.Helper()
		raw, err := c.googleRunExecutions(ctx, common, "example-job")
		if err != nil || string(raw) != "[]" || *calls != want {
			t.Fatal("freshness", err, *calls, want)
		}
	}
	check(context.Background(), 1)
	check(context.Background(), 1)
	check(withFreshReads(context.Background()), 2)
	noteProviderMutation("lock")
	check(context.Background(), 2)
	noteProviderMutation("run")
	check(context.Background(), 3)
	now = now.Add(readDedupWindow)
	check(context.Background(), 4)
}

func TestGoogleRunExecutionsIdentityAndCancellation(t *testing.T) {
	for _, mode := range []string{"identity", "number", "canceled", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			user := identityUserFixture
			if mode == "identity" {
				user = strings.ReplaceAll(user, "operator@", "foreign@")
			}
			r, _ := identityReaderFixture(t, user, identityProjectFixture, 200)
			target := runExecutionTarget()
			if mode == "number" {
				target.Identity.ProjectNumber = "987654321"
			}
			base, calls := r.base, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if strings.HasSuffix(req.URL.Path, "/executions") {
					calls++
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				return base.RoundTrip(req)
			})
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			if mode == "canceled" {
				cancel()
			}
			raw, err := r.runExecutions(ctx, target)
			want := 0
			if mode == "deadline" {
				want = 1
			}
			if err == nil || len(raw) != 0 || calls != want {
				t.Fatal("identity/deadline failed", err, calls)
			}
		})
	}
}

func TestGoogleRunExecutionsNoFallback(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	c, _, sdk := googleSnapshotClientFixture(t, r)
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", region: "us-central1"}
	runExecutionPagesFixture(t, r, []string{`{}`, `{}`}, []int{200, 403}, "example-job")
	_, err := c.googleRunExecutions(context.Background(), common, "example-job")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.googleRunExecutions(withFreshReads(context.Background()), common, "example-job"); err == nil {
		t.Fatal("denial accepted")
	}
	if strings.Contains(strings.Join(providerCommandLog(t, sdk), "\n"), "run jobs executions ") {
		t.Fatal("legacy fallback")
	}
	// Without the official identity the read is refused; there is no legacy path.
	c.googleIdentity = nil
	if raw, err := c.googleRunExecutions(withFreshReads(context.Background()), common, "example-job"); err == nil || len(raw) != 0 {
		t.Fatal("read without the official identity", err)
	}
	if strings.Contains(strings.Join(providerCommandLog(t, sdk), "\n"), "run jobs executions ") {
		t.Fatal("legacy fallback")
	}
}

func TestGoogleRunExecutionsAdmission(t *testing.T) {
	for _, mode := range []string{"nil client", "nil context", "zero timeout", "large timeout", "region", "job"} {
		t.Run(mode, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			r.base = identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("invalid request dispatched"); return nil, nil })
			c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", region: "us-central1"}
			ctx, job := context.Background(), "example-job"
			switch mode {
			case "nil client":
				c = nil
			case "nil context":
				ctx = nil
			case "zero timeout":
				c.commandTimeout = 0
			case "large timeout":
				c.commandTimeout = readTimeout + time.Second
			case "region":
				common.region = "foreign/path"
			case "job":
				job = "foreign/path"
			}
			if raw, err := c.googleRunExecutions(ctx, common, job); err == nil || len(raw) != 0 {
				t.Fatal("invalid admission accepted")
			}
		})
	}
}

func TestGoogleRunExecutionsCacheIsolationAndFailure(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: runTestClock}
	c.reuseIdentities()
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", region: "us-central1"}
	base, calls, denied := r.base, 0, false
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if !strings.HasSuffix(req.URL.Path, "/executions") {
			return base.RoundTrip(req)
		}
		calls++
		status := 200
		if denied {
			status = 403
		}
		return inheritedRoleHTTPResponse(req, `{}`, status), nil
	})
	check := func(ctx context.Context, job string, want int, fail bool) []byte {
		t.Helper()
		raw, err := c.googleRunExecutions(ctx, common, job)
		if (err != nil) != fail || calls != want || err != nil && len(raw) != 0 {
			t.Fatal("cache isolation/failure", err, calls, want)
		}
		if err == nil && string(raw) != "[]" {
			t.Fatal("mutable cached result")
		}
		return raw
	}
	ctx := context.Background()
	raw := check(ctx, "example-job", 1, false)
	raw[0] = 'x'
	check(ctx, "example-job", 1, false)
	check(ctx, "second-job", 2, false)
	common.region = "europe-west1"
	check(ctx, "example-job", 3, false)
	common.region = "us-central1"
	check(ctx, "example-job", 3, false)
	denied = true
	check(withFreshReads(ctx), "example-job", 4, true)
	check(ctx, "example-job", 5, true)
	denied = false
	check(ctx, "example-job", 6, false)
	for _, mode := range []string{"account", "project", "number"} {
		original := common
		switch mode {
		case "account":
			common.account = "foreign@example.com"
		case "project":
			common.project = "foreign-project"
		case "number":
			common.projectNumber = "987654321"
		}
		check(ctx, "example-job", 6, true)
		common = original
	}
}
