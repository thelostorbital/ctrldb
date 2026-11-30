// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
)

func googleSchedulerJobItem(name string) string {
	return `{"name":"projects/example-project/locations/us-central1/jobs/` + name + `"}`
}

func schedulerJobPagesFixture(t *testing.T, reader *googleIdentityReader, pages []string, statuses []int) *int {
	t.Helper()
	base := reader.base
	calls := new(int)
	reader.base = identityRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host != "cloudscheduler.googleapis.com" || request.URL.Path != "/v1/projects/example-project/locations/us-central1/jobs" {
			return base.RoundTrip(request)
		}
		index := *calls
		*calls++
		if request.Method != "GET" || request.URL.Path != "/v1/projects/example-project/locations/us-central1/jobs" || request.Header.Get("X-Goog-User-Project") != "example-project" || request.Header.Get("Authorization") != "Bearer fictional-access" || request.URL.Query().Get("fields") != googleSchedulerJobsProjection || request.URL.Query().Has("pageSize") || request.URL.Query().Has("filter") || request.URL.Query().Has("returnPartialSuccess") {
			t.Fatal("incorrect job request")
		}
		if index >= len(pages) {
			t.Fatal("unexpected job retry/page")
		}
		status := 200
		if index < len(statuses) {
			status = statuses[index]
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(pages[index])), Request: request}, nil
	})
	return calls
}

func TestGoogleSchedulerJobsPreserveIdentityAndPagination(t *testing.T) {
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	calls := schedulerJobPagesFixture(t, reader, []string{`{"jobs":[` + googleSchedulerJobItem("second-job") + `],"nextPageToken":"next"}`, `{"jobs":[` + googleSchedulerJobItem("first-job") + `]}`}, nil)
	base := reader.base
	reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "cloudscheduler.googleapis.com" && *calls == 1 && req.URL.Query().Get("pageToken") != "next" {
			t.Fatal("lost pagination")
		}
		return base.RoundTrip(req)
	})
	c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: runTestClock}
	got, err := c.readSchedulerJobs(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", region: "us-central1"})
	if err != nil || len(got) != 2 || *calls != 2 {
		t.Fatal("incomplete schedulerJobs", err)
	}
	if got[0].Kind != observation.ResourceSchedulerJob || got[0].Name != "second-job" || got[0].Location != "us-central1" || got[0].ProviderID != "projects/example-project/locations/us-central1/jobs/second-job" {
		t.Fatal("job identity changed", got)
	}

}

func TestGoogleSchedulerJobsRejectIncompleteOrAmbiguousLists(t *testing.T) {
	item := googleSchedulerJobItem("first-job")
	for _, test := range []struct {
		name     string
		pages    []string
		statuses []int
	}{
		{"denied", []string{`{"error":{"message":"sensitive text"}}`}, []int{403}},
		{"absent", []string{`{}`}, []int{404}},

		{"quota", []string{`{}`}, []int{429}},
		{"transient", []string{`{}`}, []int{503}},
		{"partial denied", []string{`{"jobs":[` + item + `],"nextPageToken":"next"}`, `{}`}, []int{200, 403}},
		{"cycle", []string{`{"nextPageToken":"next"}`, `{"nextPageToken":"next"}`}, nil},
		{"duplicate job", []string{`{"jobs":[` + item + `],"nextPageToken":"next"}`, `{"jobs":[` + item + `]}`}, nil},
		{"partial warning", []string{`{"warning":{"code":"PARTIAL_SUCCESS"}}`}, nil},
		{"contradictory warning", []string{`{"jobs":[` + item + `],"warning":{"code":"NO_RESULTS_ON_PAGE"}}`}, nil},
		{"null", []string{`null`}, nil},
		{"null items", []string{`{"jobs":null}`}, nil},
		{"null entry", []string{`{"jobs":[null]}`}, nil},
		{"null token", []string{`{"nextPageToken":null}`}, nil},
		{"duplicate key", []string{`{"jobs":[],"jobs":[]}`}, nil},
		{"unknown", []string{`{"extra":true}`}, nil},
		{"missing name", []string{`{"jobs":[{}]}`}, nil},
		{"null name", []string{`{"jobs":[{"name":null}]}`}, nil},
		{"unknown item", []string{`{"jobs":[{"name":"projects/example-project/locations/us-central1/jobs/example-job","extra":true}]}`}, nil},
		{"duplicate name", []string{`{"jobs":[{"name":"first","name":"second"}]}`}, nil},
		{"foreign project", []string{`{"jobs":[` + strings.ReplaceAll(item, "example-project", "foreign-project") + `]}`}, nil},
		{"numeric project", []string{`{"jobs":[` + strings.ReplaceAll(item, "example-project", "123456789") + `]}`}, nil},
		{"foreign region", []string{`{"jobs":[` + strings.ReplaceAll(item, "us-central1", "europe-west1") + `]}`}, nil},
		{"empty id", []string{`{"jobs":[` + googleSchedulerJobItem("") + `]}`}, nil},
		{"child instead of job", []string{`{"jobs":[` + googleSchedulerJobItem("job/child") + `]}`}, nil},
		{"partial locations", []string{`{"unreachable":["us-central1"]}`}, nil},
		{"trailing", []string{`{} {}`}, nil},
		{"oversized", []string{strings.Repeat(" ", int(readStdoutLimit)+1)}, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			calls := schedulerJobPagesFixture(t, reader, test.pages, test.statuses)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			raw, err := reader.schedulerJobs(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"}, "us-central1")
			if err == nil || len(raw) != 0 || strings.Contains(err.Error(), "sensitive") || *calls != len(test.pages) {
				t.Fatalf("invalid job list accepted/retried: %v calls=%d", err, *calls)
			}
		})
	}
}

func TestGoogleSchedulerJobsEmptyPageAndFreshReads(t *testing.T) {
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	calls := schedulerJobPagesFixture(t, reader, []string{`{"nextPageToken":"next"}`, `{}`, `{"jobs":[]}`, `{}`, `{}`}, nil)
	now := runTestNow
	c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: func() time.Time { return now }}
	c.reuseIdentities()
	target := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", region: "us-central1"}
	check := func(ctx context.Context, want int) {
		t.Helper()
		raw, err := c.googleSchedulerJobs(ctx, target)
		if err != nil || string(raw) != "[]" || *calls != want {
			t.Fatalf("empty/reuse: %s %v calls=%d", raw, err, *calls)
		}
	}
	check(context.Background(), 2)
	check(context.Background(), 2)
	check(withFreshReads(context.Background()), 3)
	noteProviderMutation("project")
	check(context.Background(), 4)
	now = now.Add(readDedupWindow)
	check(context.Background(), 5)
}

func TestGoogleSchedulerJobsDeadlineAndIdentity(t *testing.T) {
	for _, mode := range []string{"identity", "number", "deadline", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			user := identityUserFixture
			if mode == "identity" {
				user = strings.ReplaceAll(user, "operator@", "foreign@")
			}
			reader, _ := identityReaderFixture(t, user, identityProjectFixture, 200)
			base := reader.base
			calls := 0
			reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "cloudscheduler.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				<-req.Context().Done()
				return nil, req.Context().Err()
			})
			c := &ReadClient{googleIdentity: reader, commandTimeout: 100 * time.Millisecond, clock: runTestClock}
			target := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", region: "us-central1"}
			if mode == "number" {
				target.projectNumber = "987654321"
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "canceled" {
				cancel()
			}
			start := time.Now()
			raw, err := c.googleSchedulerJobs(ctx, target)
			want := 0
			if mode == "deadline" {
				want = 1
			}
			if err == nil || len(raw) != 0 || calls != want || time.Since(start) > time.Second {
				t.Fatal("deadline/identity did not stop job observation", err, calls)
			}
		})
	}
}

func TestGoogleSchedulerJobsHTTPSCancellationAndRedirect(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				if req.Host != "cloudscheduler.googleapis.com" || req.URL.Query().Get("fields") != googleSchedulerJobsProjection || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Error("bad job HTTPS request")
					w.WriteHeader(400)
					return
				}
				if mode == "redirect" {
					w.Header().Set("Location", "https://other.invalid/sensitive")
					w.WriteHeader(302)
					return
				}
				if mode == "deadline" {
					<-req.Context().Done()
					return
				}
				_, _ = io.WriteString(w, `{"jobs":[`+googleSchedulerJobItem("first-job")+`]}`)
			}))
			defer server.Close()
			reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := reader.base
			transport := server.Client().Transport.(*http.Transport).Clone()
			transport.TLSClientConfig.ServerName = "127.0.0.1"
			transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}
			reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "cloudscheduler.googleapis.com" {
					return transport.RoundTrip(req)
				}
				return base.RoundTrip(req)
			})
			reader.closeIdle = transport.CloseIdleConnections
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			started := time.Now()
			raw, err := reader.schedulerJobs(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"}, "us-central1")
			if mode == "success" {
				if err != nil || len(raw) == 0 {
					t.Fatal("HTTPS job read failed", err)
				}
			} else if err == nil || len(raw) != 0 {
				t.Fatal("redirect/interrupted job evidence accepted")
			}
			if calls.Load() != 1 || time.Since(started) > time.Second {
				t.Fatal("job HTTPS retry or cancellation lost")
			}
		})
	}
}

func TestGoogleSchedulerJobsCapabilityAndAggregateBound(t *testing.T) {
	query := "?%24alt=json%3Benum-encoding%3Dint"
	for _, fault := range []string{"host", "path", "scheme", "project", "fields", "duplicate", "page size", "partial", "soft deleted", "filter", "token", "method", "body", "conditional", "invalid query"} {
		t.Run(fault, func(t *testing.T) {
			transport := &googleSchedulerJobsHTTP{target: googleIdentityTarget{Project: "example-project"}, region: "us-central1", base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("capability dispatched"); return nil, nil })}
			req, _ := http.NewRequest("GET", "https://cloudscheduler.googleapis.com/v1/projects/example-project/locations/us-central1/jobs"+query, nil)
			switch fault {
			case "host":
				req.URL.Host = "other.invalid"
			case "path":
				req.URL.Path += "/foreign-job"
			case "scheme":
				req.URL.Scheme = "http"
			case "project":
				req.URL.Path = strings.ReplaceAll(req.URL.Path, "example-project", "foreign-project")
			case "fields":
				req.URL.RawQuery += "&fields=name"
			case "duplicate":
				req.URL.RawQuery += "&%24alt=json%3Benum-encoding%3Dint"
			case "page size":
				req.URL.RawQuery += "&pageSize=100"
			case "partial":
				req.URL.RawQuery += "&returnPartialSuccess=true"
			case "soft deleted":
				req.URL.RawQuery += "&softDeleted=true"
			case "filter":
				req.URL.RawQuery += "&prefix=example"
			case "token":
				req.URL.RawQuery += "&pageToken=unexpected"
			case "method":
				req.Method = "POST"
			case "body":
				req.Body = io.NopCloser(strings.NewReader("{}"))
			case "conditional":
				req.Header.Set("If-None-Match", "etag")
			case "invalid query":
				req.URL.RawQuery += "&x=%zz"
			}
			if _, err := transport.RoundTrip(req); err == nil {
				t.Fatal("unsafe request accepted")
			}
		})
	}
	calls := 0
	transport := &googleSchedulerJobsHTTP{target: googleIdentityTarget{Project: "example-project"}, region: "us-central1", bytes: readStdoutLimit - 30, base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return inheritedRoleHTTPResponse(req, `{"nextPageToken":"next"}`, 200), nil
	})}
	req, _ := http.NewRequest("GET", "https://cloudscheduler.googleapis.com/v1/projects/example-project/locations/us-central1/jobs"+query, nil)
	response, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	req.URL.RawQuery += "&pageToken=next"
	if response, err = transport.RoundTrip(req); err == nil || response != nil || calls != 2 {
		t.Fatal("aggregate bound reset")
	}
}

func TestGoogleSchedulerJobsNoFallback(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	c, _, sdk := googleSnapshotClientFixture(t, r)
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", region: "us-central1"}
	schedulerJobPagesFixture(t, r, []string{`{"jobs":[` + googleSchedulerJobItem("example-job") + `]}`, `{"error":{"message":"sensitive detail"}}`}, []int{200, 403})
	_, err := c.readSchedulerJobs(context.Background(), common)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.readSchedulerJobs(withFreshReads(context.Background()), common); err == nil {
		t.Fatal("denial accepted")
	}
	if strings.Contains(strings.Join(providerCommandLog(t, sdk), "\n"), "scheduler jobs ") {
		t.Fatal("native fallback")
	}
	// Without the official identity the read is refused; there is no legacy path.
	c.googleIdentity = nil
	if raw, err := c.readSchedulerJobs(withFreshReads(context.Background()), common); err == nil || len(raw) != 0 {
		t.Fatal("read without the official identity", err)
	}
	if strings.Contains(strings.Join(providerCommandLog(t, sdk), "\n"), "scheduler jobs ") {
		t.Fatal("legacy fallback")
	}
}

func TestGoogleSchedulerJobsCacheIsolationAndFailure(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	now := runTestNow
	c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: func() time.Time { return now }}
	c.reuseIdentities()
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", region: "us-central1"}
	base, calls, fail := r.base, 0, false
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "cloudscheduler.googleapis.com" {
			return base.RoundTrip(req)
		}
		calls++
		if fail {
			return inheritedRoleHTTPResponse(req, `{"error":{"message":"sensitive"}}`, 503), nil
		}
		return inheritedRoleHTTPResponse(req, `{"jobs":[`+strings.ReplaceAll(googleSchedulerJobItem("example-job"), "us-central1", common.region)+`]}`, 200), nil
	})
	check := func(ctx context.Context, want int, wantError bool) []byte {
		t.Helper()
		raw, err := c.googleSchedulerJobs(ctx, common)
		if (err != nil) != wantError || calls != want || (err != nil && (len(raw) != 0 || strings.Contains(err.Error(), "sensitive"))) {
			t.Fatal("cache boundary", calls, want, err)
		}
		if err == nil && string(raw) != "["+strings.ReplaceAll(googleSchedulerJobItem("example-job"), "us-central1", common.region)+"]" {
			t.Fatal("cached data mutated")
		}
		return raw
	}
	ctx := context.Background()
	raw := check(ctx, 1, false)
	raw[2] = 'x'
	check(ctx, 1, false)
	noteProviderMutation("lock")
	check(ctx, 1, false)
	noteProviderMutation("storage")
	check(ctx, 2, false)
	check(withFreshReads(ctx), 3, false)
	now = now.Add(readDedupWindow)
	check(ctx, 4, false)
	fail = true
	check(withFreshReads(ctx), 5, true)
	check(ctx, 6, true)
	fail = false
	check(ctx, 7, false)
	common.region = "europe-west1"
	check(ctx, 8, false)
	common.region = "us-central1"
	check(ctx, 8, false)
	for _, field := range []string{"account", "project", "number"} {
		original := common
		switch field {
		case "account":
			common.account = "foreign@example.com"
		case "project":
			common.project = "foreign-project"
		case "number":
			common.projectNumber = "987654321"
		}
		check(ctx, 8, true)
		common = original
	}
}
func TestGoogleSchedulerJobsAdmission(t *testing.T) {
	for _, fault := range []string{"nil client", "nil context", "zero timeout", "large timeout", "invalid region"} {
		t.Run(fault, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			r.base = identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("invalid admission dispatched"); return nil, nil })
			c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", region: "us-central1"}
			ctx := context.Background()
			switch fault {
			case "nil client":
				c = nil
			case "nil context":
				ctx = nil
			case "zero timeout":
				c.commandTimeout = 0
			case "large timeout":
				c.commandTimeout = readTimeout + time.Second
			case "invalid region":
				common.region = "foreign/path"
			}
			if raw, err := c.googleSchedulerJobs(ctx, common); err == nil || len(raw) != 0 {
				t.Fatal("invalid admission")
			}
		})
	}
}

func TestGoogleSchedulerJobsPreserveUnderscoreNames(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	schedulerJobPagesFixture(t, r, []string{`{"jobs":[` + googleSchedulerJobItem("job_2026") + `]}`}, nil)
	c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
	got, err := c.readSchedulerJobs(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", region: "us-central1"})
	if err != nil || len(got) != 1 || got[0].Name != "job_2026" {
		t.Fatal("scheduler ID narrowed", err)
	}
}
