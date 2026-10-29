// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestGoogleAddressAbsence(t *testing.T) {
	for _, fault := range []string{"none", "legacy", "pages", "existing", "late existing", "late denied", "denied", "absent", "quota", "transient", "malformed", "null", "null items", "duplicate", "wrong projection", "items alias", "token alias", "warning alias", "code alias", "id alias", "name alias", "selfLink alias", "warning", "cycle", "oversized", "canceled", "deadline", "project", "name", "pending", "late pending", "pending denied", "pending malformed"} {
		t.Run(fault, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			c, _, sdk := googleSnapshotClientFixture(t, r)
			c.reuseIdentities()
			now := c.clock()
			c.clock = func() time.Time { return now }
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			name := "example-address"
			if fault == "project" {
				common.projectNumber = "987654321"
			}
			if fault == "name" {
				name = "../foreign"
			}
			if fault == "deadline" {
				c.commandTimeout = 100 * time.Millisecond
			}
			if fault == "legacy" {
				c.googleIdentity = nil
				scriptResponseSequence(t, sdk, "compute_addresses_list", `[]`, `[]`)
			}
			scriptResponseSequence(t, sdk, "compute_operations_list", `[]`, `[]`)
			switch fault {
			case "pending":
				scriptResponseSequence(t, sdk, "compute_operations_list", `[{"id":"1","status":"RUNNING"}]`)
			case "late pending":
				scriptResponseSequence(t, sdk, "compute_operations_list", `[]`, `[{"id":"1","status":"RUNNING"}]`)
			case "pending denied":
				scriptResponse(t, sdk, "compute_operations_list.1", "sensitive detail", 23)
			case "pending malformed":
				scriptResponseSequence(t, sdk, "compute_operations_list", `{`)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls, pending, base := 0, 0, r.base
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				if strings.HasSuffix(req.URL.Path, "/operations") {
					pending++
					q := req.URL.Query()
					if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/regions/us-central1/operations" || q.Get("filter") != googleTargetPendingFilter("projects/example-project/regions/us-central1/addresses/"+name) || q.Get("fields") != "items(id,status),nextPageToken,warning(code)" || q.Get("maxResults") != "500" || req.Header.Get("X-Goog-User-Project") != "example-project" {
						t.Fatal("pending scope")
					}
					status, raw := 200, `{}`
					switch fault {
					case "pending":
						raw = `{"items":[{"id":"1","status":"RUNNING"}]}`
					case "late pending":
						if pending == 2 {
							raw = `{"items":[{"id":"1","status":"RUNNING"}]}`
						}
					case "pending denied":
						status, raw = 403, `{"error":{"message":"sensitive detail"}}`
					case "pending malformed":
						raw = `{`
					}
					return inheritedRoleHTTPResponse(req, raw, status), nil
				}
				calls++
				q := req.URL.Query()
				if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/regions/us-central1/addresses" || q.Get("filter") != googleAddressAbsenceFilter(name) || q.Get("fields") != "items(id,name,selfLink),nextPageToken,warning(code)" || q.Get("maxResults") != "500" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("administrative absence scope")
				}
				priorPending := calls - 1
				if fault == "pages" {
					priorPending = (calls - 1) / 2
				}
				if fault == "cycle" {
					priorPending = 0
				}
				if pending != priorPending {
					t.Fatal("resource/pending pass order")
				}
				status, raw := 200, `{}`
				switch fault {
				case "pages":
					if calls%2 == 1 {
						raw = `{"nextPageToken":"next"}`
					} else if q.Get("pageToken") != "next" {
						t.Fatal("page token")
					}
				case "existing":
					raw = `{"items":[{"id":"18446744073709551615","name":"prefix-example-address-suffix","selfLink":"https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1/addresses/prefix-example-address-suffix"}]}`
				case "late existing":
					if calls == 2 {
						raw = `{"items":[{}]}`
					}
				case "late denied":
					if calls == 2 {
						status = 403
					}
				case "denied":
					status = 403
				case "absent":
					status = 404
				case "quota":
					status = 429
				case "transient":
					status = 503
				case "malformed":
					raw = `{`
				case "null":
					raw = `null`
				case "null items":
					raw = `{"items":null}`
				case "duplicate":
					raw = `{"items":[],"items":[]}`
				case "wrong projection":
					raw = `{"items":[{"network":"foreign"}]}`
				case "items alias":
					raw = `{"ITEMS":[]}`
				case "token alias":
					raw = `{"NEXTPAGETOKEN":"next"}`
				case "warning alias":
					raw = `{"WARNING":{"code":"NO_RESULTS_ON_PAGE"}}`
				case "code alias":
					raw = `{"warning":{"CODE":"NO_RESULTS_ON_PAGE"}}`
				case "id alias":
					raw = `{"items":[{"ID":"5001"}]}`
				case "name alias":
					raw = `{"items":[{"NAME":"example-address"}]}`
				case "selfLink alias":
					raw = `{"items":[{"SELFLINK":"foreign"}]}`
				case "warning":
					raw = `{"warning":{"code":"UNREACHABLE"}}`
				case "cycle":
					raw = `{"nextPageToken":"next"}`
				case "oversized":
					raw = strings.Repeat("x", int(readStdoutLimit)+1)
				case "canceled":
					cancel()
				case "deadline":
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				if status != 200 {
					raw = `{"error":{"message":"sensitive detail"}}`
				}
				return inheritedRoleHTTPResponse(req, raw, status), nil
			})
			var err error
			for pass := 0; pass < 2; pass++ {
				if pass > 0 {
					now = now.Add(readDedupWindow + time.Millisecond)
				}
				err = c.requireAddressAbsence(ctx, common, "us-central1", name)
				if err != nil {
					break
				}
			}
			success := fault == "none" || fault == "legacy" || fault == "pages"
			if success && err != nil || !success && err == nil {
				t.Fatal("incorrect absence decision", err)
			}
			if err != nil && strings.Contains(err.Error(), "sensitive") {
				t.Fatal("provider detail leaked")
			}
			wantCalls, wantPending := 1, 0
			switch fault {
			case "none":
				wantCalls, wantPending = 2, 2
			case "legacy":
				wantCalls, wantPending = 0, 2
			case "pages":
				wantCalls, wantPending = 4, 2
			case "late existing", "late denied":
				wantCalls, wantPending = 2, 1
			case "cycle":
				wantCalls = 2
			case "project", "name":
				wantCalls = 0
			case "pending", "pending denied", "pending malformed":
				wantPending = 1
			case "late pending":
				wantCalls, wantPending = 2, 2
			}
			commands := strings.Join(providerCommandLog(t, sdk), "\n")
			observedPending := pending
			if fault == "legacy" {
				observedPending = strings.Count(commands, "compute operations list")
			}
			if calls != wantCalls || observedPending != wantPending {
				t.Fatal("retry or work after failed absence", calls, wantCalls, commands)
			}
			if fault == "legacy" {
				if strings.Count(commands, "compute addresses list") != 2 || !strings.Contains(commands, "--format=json(id,name,selfLink)") {
					t.Fatal("legacy projection/freshness")
				}
			} else if strings.Contains(commands, "compute ") {
				t.Fatal("legacy fallback")
			}
			if fault == "legacy" && wantPending > 0 && !strings.Contains(commands, "--filter=targetLink=https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1/addresses/example-address AND status!=DONE") {
				t.Fatal("pending operation scope changed")
			}
			for _, command := range providerCommandLog(t, sdk) {
				if strings.Contains(command, "compute ") && !strings.Contains(command, " list ") {
					t.Fatal("absence gained mutation capability")
				}
			}
		})
	}
}

func TestGoogleAddressAbsenceProjection(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" {
			return base.RoundTrip(req)
		}
		return inheritedRoleHTTPResponse(req, `{"items":[{"id":"18446744073709551615","name":"example-address","selfLink":"example-link"}]}`, 200), nil
	})
	c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	raw, err := c.readAddressAbsence(context.Background(), common, "us-central1", "example-address")
	if err != nil || string(raw) != `[{"id":"18446744073709551615","name":"example-address","selfLink":"example-link"}]` {
		t.Fatal("projection", err)
	}
}
func TestGoogleAddressAbsenceCache(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	now := runTestNow
	c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: func() time.Time { return now }}
	c.reuseIdentities()
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	base, calls, fail := r.base, 0, false
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" {
			return base.RoundTrip(req)
		}
		calls++
		if fail {
			return inheritedRoleHTTPResponse(req, `{"error":{"message":"sensitive detail"}}`, 503), nil
		}
		return inheritedRoleHTTPResponse(req, `{"items":[{"id":"18446744073709551615","name":"example-address","selfLink":"example-link"}]}`, 200), nil
	})
	region := "us-central1"
	check := func(ctx context.Context, name string, want int, wantError bool) []byte {
		t.Helper()
		raw, err := c.readAddressAbsence(ctx, common, region, name)
		if (err != nil) != wantError || calls != want || (err != nil && (len(raw) != 0 || strings.Contains(err.Error(), "sensitive"))) {
			t.Fatal("cache boundary", calls, want, err)
		}
		if err == nil && string(raw) != `[{"id":"18446744073709551615","name":"example-address","selfLink":"example-link"}]` {
			t.Fatal("canonical projection")
		}
		return raw
	}
	ctx := context.Background()
	raw := check(ctx, "example-address", 1, false)
	raw[0] = 'x'
	check(ctx, "example-address", 1, false)
	noteProviderMutation("lock")
	check(ctx, "example-address", 1, false)
	noteProviderMutation("project")
	check(ctx, "example-address", 2, false)
	check(withFreshReads(ctx), "example-address", 3, false)
	now = now.Add(readDedupWindow)
	check(ctx, "example-address", 4, false)
	check(ctx, "another-address", 5, false)
	fail = true
	check(withFreshReads(ctx), "another-address", 6, true)
	check(ctx, "another-address", 7, true)
	fail = false
	check(ctx, "another-address", 8, false)
	region = "europe-west1"
	check(ctx, "another-address", 9, false)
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
		check(ctx, "another-address", 9, true)
		common = original
	}
}

func TestGoogleAddressAbsenceAdmission(t *testing.T) {
	for _, fault := range []string{"nil client", "nil context", "canceled", "expired", "timeout zero", "timeout large", "account", "project", "number", "name", "region"} {
		t.Run(fault, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			ctx := context.Background()
			name := "example-address"
			region := "us-central1"
			switch fault {
			case "nil client":
				c = nil
			case "nil context":
				ctx = nil
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "expired":
				var cancel context.CancelFunc
				ctx, cancel = context.WithDeadline(ctx, time.Now().Add(-time.Second))
				defer cancel()
			case "timeout zero":
				c.commandTimeout = 0
			case "timeout large":
				c.commandTimeout = readTimeout + time.Second
			case "account":
				common.account = "invalid"
			case "project":
				common.project = "../foreign"
			case "number":
				common.projectNumber = "invalid"
			case "name":
				name = "../foreign"
			case "region":
				region = "../foreign"
			}
			r.base = identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("invalid admission dispatched"); return nil, nil })
			if raw, err := c.readAddressAbsence(ctx, common, region, name); err == nil || len(raw) != 0 {
				t.Fatal("invalid admission")
			}
		})
	}
}
func TestGoogleAddressAbsenceCapabilityAndBound(t *testing.T) {
	name := "example-address"
	request := func() *http.Request {
		u, _ := url.Parse("https://compute.googleapis.com/compute/v1/projects/example-project/regions/us-central1/addresses")
		q := u.Query()
		q.Set("filter", googleAddressAbsenceFilter(name))
		q.Set("maxResults", "500")
		u.RawQuery = q.Encode()
		return &http.Request{Method: http.MethodGet, URL: u, Header: make(http.Header)}
	}
	for _, fault := range []string{"method", "host", "path", "filter", "duplicate", "partial", "body", "conditional"} {
		t.Run(fault, func(t *testing.T) {
			transport := &googleAddressAbsenceHTTP{project: "example-project", region: "us-central1", name: name, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unsafe capability dispatched"); return nil, nil })}
			req := request()
			q := req.URL.Query()
			switch fault {
			case "method":
				req.Method = http.MethodPost
			case "host":
				req.URL.Host = "example.invalid"
			case "path":
				req.URL.Path = "/compute/v1/projects/example-project/global/networks"
			case "filter":
				q.Set("filter", "status != DONE")
			case "duplicate":
				q.Add("maxResults", "500")
			case "partial":
				q.Set("returnPartialSuccess", "true")
			case "body":
				req.Body = io.NopCloser(strings.NewReader("{}"))
			case "conditional":
				req.Header.Set("If-None-Match", "old")
			}
			req.URL.RawQuery = q.Encode()
			if _, err := transport.RoundTrip(req); err == nil {
				t.Fatal("unsafe request accepted")
			}
		})
	}
	calls := 0
	transport := &googleAddressAbsenceHTTP{project: "example-project", region: "us-central1", name: name, bytes: readStdoutLimit - 4, base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return inheritedRoleHTTPResponse(req, "{}", 200), nil
	})}
	for range 2 {
		response, err := transport.RoundTrip(request())
		if err != nil {
			t.Fatal("bounded page rejected", err)
		}
		_ = response.Body.Close()
	}
	if _, err := transport.RoundTrip(request()); err == nil || calls != 3 {
		t.Fatal("aggregate bound reset between pages")
	}
}
