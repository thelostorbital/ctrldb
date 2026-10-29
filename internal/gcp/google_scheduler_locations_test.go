// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"encoding/json"
)

func googleSchedulerLocationItem(name string) string {
	return `{"locationId":"` + name + `"}`
}

func schedulerLocationPagesFixture(t *testing.T, reader *googleIdentityReader, pages []string, statuses []int) *int {
	t.Helper()
	base := reader.base
	calls := new(int)
	reader.base = identityRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host != "cloudscheduler.googleapis.com" || request.URL.Path != "/v1/projects/example-project/locations" {
			return base.RoundTrip(request)
		}
		index := *calls
		*calls++
		if request.Method != "GET" || request.URL.Path != "/v1/projects/example-project/locations" || request.Header.Get("X-Goog-User-Project") != "example-project" || request.Header.Get("Authorization") != "Bearer fictional-access" || request.URL.Query().Get("fields") != googleSchedulerLocationsProjection || request.URL.Query().Has("pageSize") || request.URL.Query().Has("filter") || request.URL.Query().Has("returnPartialSuccess") {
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

func TestGoogleSchedulerLocationsPreserveIdentityAndPagination(t *testing.T) {
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	calls := schedulerLocationPagesFixture(t, reader, []string{`{"locations":[` + googleSchedulerLocationItem("europe-west1") + `],"nextPageToken":"next"}`, `{"locations":[` + googleSchedulerLocationItem("us-central1") + `]}`}, nil)
	base := reader.base
	reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "cloudscheduler.googleapis.com" && *calls == 1 && req.URL.Query().Get("pageToken") != "next" {
			t.Fatal("lost pagination")
		}
		return base.RoundTrip(req)
	})
	c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: runTestClock}
	raw, err := c.googleSchedulerLocations(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"})
	var got []googleSchedulerLocationWire
	if err != nil || decodeNetworkProviderJSON(raw, &got) != nil || len(got) != 2 || *calls != 2 || got[0].LocationID != "europe-west1" || got[1].LocationID != "us-central1" {
		t.Fatal("location identity/order/pagination", err, got)
	}
	if requireBackupSchedulerLocation(raw, "us-central1") != nil {
		t.Fatal("capability not established")
	}
}

func TestGoogleSchedulerLocationsRejectIncompleteOrAmbiguousLists(t *testing.T) {
	item := googleSchedulerLocationItem("us-central1")
	for _, test := range []struct {
		name     string
		pages    []string
		statuses []int
	}{
		{"denied", []string{`{"error":{"message":"sensitive text"}}`}, []int{403}},
		{"absent", []string{`{}`}, []int{404}},

		{"quota", []string{`{}`}, []int{429}},
		{"transient", []string{`{}`}, []int{503}},
		{"partial denied", []string{`{"locations":[` + item + `],"nextPageToken":"next"}`, `{}`}, []int{200, 403}},
		{"cycle", []string{`{"nextPageToken":"next"}`, `{"nextPageToken":"next"}`}, nil},
		{"duplicate job", []string{`{"locations":[` + item + `],"nextPageToken":"next"}`, `{"locations":[` + item + `]}`}, nil},
		{"partial warning", []string{`{"warning":{"code":"PARTIAL_SUCCESS"}}`}, nil},
		{"contradictory warning", []string{`{"locations":[` + item + `],"warning":{"code":"NO_RESULTS_ON_PAGE"}}`}, nil},
		{"null", []string{`null`}, nil},
		{"null items", []string{`{"locations":null}`}, nil},
		{"null entry", []string{`{"locations":[null]}`}, nil},
		{"null token", []string{`{"nextPageToken":null}`}, nil},
		{"duplicate key", []string{`{"locations":[],"locations":[]}`}, nil},
		{"unknown", []string{`{"extra":true}`}, nil},
		{"missing location", []string{`{"locations":[{}]}`}, nil},
		{"null location", []string{`{"locations":[{"locationId":null}]}`}, nil},
		{"unknown item", []string{`{"locations":[{"locationId":"us-central1","extra":true}]}`}, nil},
		{"duplicate field", []string{`{"locations":[{"locationId":"us-central1","locationId":"europe-west1"}]}`}, nil},
		{"mixed alias", []string{`{"locations":[{"locationId":"us-central1","LocationId":"europe-west1"}]}`}, nil},
		{"top alias", []string{`{"locations":[],"Locations":[]}`}, nil},
		{"token alias", []string{`{"nextPageToken":"","NextPageToken":"hidden"}`}, nil},
		{"wrong case", []string{`{"locations":[{"LocationId":"us-central1"}]}`}, nil},
		{"invalid location", []string{`{"locations":[` + googleSchedulerLocationItem("../us-central1") + `]}`}, nil},
		{"partial locations", []string{`{"unreachable":["us-central1"]}`}, nil},
		{"trailing", []string{`{} {}`}, nil},
		{"oversized", []string{strings.Repeat(" ", int(readStdoutLimit)+1)}, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			calls := schedulerLocationPagesFixture(t, reader, test.pages, test.statuses)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			raw, err := reader.schedulerLocations(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
			if err == nil || len(raw) != 0 || strings.Contains(err.Error(), "sensitive") || *calls != len(test.pages) {
				t.Fatalf("invalid job list accepted/retried: %v calls=%d", err, *calls)
			}
		})
	}
}

func TestGoogleSchedulerLocationsEmptyPageAndFreshReads(t *testing.T) {
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	calls := schedulerLocationPagesFixture(t, reader, []string{`{"nextPageToken":"next"}`, `{}`, `{"locations":[]}`, `{}`, `{}`}, nil)
	now := runTestNow
	c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: func() time.Time { return now }}
	c.reuseIdentities()
	target := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	check := func(ctx context.Context, want int) {
		t.Helper()
		raw, err := c.googleSchedulerLocations(ctx, target)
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

func TestGoogleSchedulerLocationsDeadlineAndIdentity(t *testing.T) {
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
			target := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			if mode == "number" {
				target.projectNumber = "987654321"
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "canceled" {
				cancel()
			}
			start := time.Now()
			raw, err := c.googleSchedulerLocations(ctx, target)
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

func TestGoogleSchedulerLocationsHTTPSCancellationAndRedirect(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				if req.Host != "cloudscheduler.googleapis.com" || req.URL.Query().Get("fields") != googleSchedulerLocationsProjection || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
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
				_, _ = io.WriteString(w, `{"locations":[`+googleSchedulerLocationItem("us-central1")+`]}`)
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
			raw, err := reader.schedulerLocations(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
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

func TestGoogleSchedulerLocationsCapabilityAndAggregateBound(t *testing.T) {
	query := "?%24alt=json%3Benum-encoding%3Dint"
	for _, fault := range []string{"host", "path", "scheme", "project", "fields", "duplicate", "page size", "partial", "soft deleted", "filter", "token", "method", "body", "conditional", "invalid query"} {
		t.Run(fault, func(t *testing.T) {
			transport := &googleSchedulerLocationsHTTP{target: googleIdentityTarget{Project: "example-project"}, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("capability dispatched"); return nil, nil })}
			req, _ := http.NewRequest("GET", "https://cloudscheduler.googleapis.com/v1/projects/example-project/locations"+query, nil)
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
	transport := &googleSchedulerLocationsHTTP{target: googleIdentityTarget{Project: "example-project"}, bytes: readStdoutLimit - 30, base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return inheritedRoleHTTPResponse(req, `{"nextPageToken":"next"}`, 200), nil
	})}
	req, _ := http.NewRequest("GET", "https://cloudscheduler.googleapis.com/v1/projects/example-project/locations"+query, nil)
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

func TestGoogleSchedulerLocationsNoFallbackAndLegacyParity(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	c, _, sdk := googleSnapshotClientFixture(t, r)
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	schedulerLocationPagesFixture(t, r, []string{`{"locations":[` + googleSchedulerLocationItem("us-central1") + `]}`, `{"error":{"message":"sensitive detail"}}`}, []int{200, 403})
	got, err := c.googleSchedulerLocations(context.Background(), common)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.googleSchedulerLocations(withFreshReads(context.Background()), common); err == nil {
		t.Fatal("denial accepted")
	}
	if strings.Contains(strings.Join(providerCommandLog(t, sdk), "\n"), "scheduler locations ") {
		t.Fatal("native fallback")
	}
	c.googleIdentity = nil
	scriptResponse(t, sdk, "scheduler_locations_list", "["+googleSchedulerLocationItem("us-central1")+"]", 0)
	legacy, err := c.googleSchedulerLocations(context.Background(), common)
	var a, b []googleSchedulerLocationWire
	if err != nil || decodeNetworkProviderJSON(got, &a) != nil || decodeNetworkProviderJSON(legacy, &b) != nil || !reflect.DeepEqual(a, b) {
		t.Fatal("legacy resource identity changed", err)
	}
}

func TestGoogleSchedulerLocationsCacheIsolationAndFailure(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	now := runTestNow
	c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: func() time.Time { return now }}
	c.reuseIdentities()
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	base, calls, fail := r.base, 0, false
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "cloudscheduler.googleapis.com" {
			return base.RoundTrip(req)
		}
		calls++
		if fail {
			return inheritedRoleHTTPResponse(req, `{"error":{"message":"sensitive"}}`, 503), nil
		}
		return inheritedRoleHTTPResponse(req, `{"locations":[`+googleSchedulerLocationItem("us-central1")+`]}`, 200), nil
	})
	check := func(ctx context.Context, want int, wantError bool) []byte {
		t.Helper()
		raw, err := c.googleSchedulerLocations(ctx, common)
		if (err != nil) != wantError || calls != want || (err != nil && (len(raw) != 0 || strings.Contains(err.Error(), "sensitive"))) {
			t.Fatal("cache boundary", calls, want, err)
		}
		if err == nil && string(raw) != "["+googleSchedulerLocationItem("us-central1")+"]" {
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
	check(ctx, 7, false)
	common.region = "us-central1"
	check(ctx, 7, false)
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
		check(ctx, 7, true)
		common = original
	}
}
func TestGoogleSchedulerLocationsAdmission(t *testing.T) {
	for _, fault := range []string{"nil client", "nil context", "zero timeout", "large timeout"} {
		t.Run(fault, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			r.base = identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("invalid admission dispatched"); return nil, nil })
			c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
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
			}
			if raw, err := c.googleSchedulerLocations(ctx, common); err == nil || len(raw) != 0 {
				t.Fatal("invalid admission")
			}
		})
	}
}

func TestGoogleSchedulerLocationsBackupOrdering(t *testing.T) {
	request := backupTransferFixture(t)
	plan, err := RenderBackupTransfer(request, "ctrldb-example")
	if err != nil {
		t.Fatal(err)
	}
	region := request.Home.Configuration.Region()
	at := runTestNow.Add(-time.Minute)
	var wire map[string]any
	if json.Unmarshal(plan.SchedulerJSON(), &wire) != nil {
		t.Fatal("fixture")
	}
	wire["state"], wire["userUpdateTime"] = "PAUSED", at.Format(time.RFC3339Nano)
	job := string(backupBucketJSON(t, wire))
	expected := backupReplicationExpectation{at: at, state: "PAUSED"}
	want, err := plan.CompareScheduler([]byte(job), at, runTestNow, "PAUSED")
	if err != nil {
		t.Fatal(err)
	}
	for _, native := range []bool{true, false} {
		for _, fault := range []string{"none", "unavailable", "null", "malformed", "duplicate", "denied", "canceled"} {
			t.Run(map[bool]string{true: "native", false: "legacy"}[native]+"/"+fault, func(t *testing.T) {
				reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
				c, _, sdk := googleSnapshotClientFixture(t, reader)
				c.clock = runTestClock
				if !native {
					c.googleIdentity = nil
				}
				c.reuseIdentities()
				initial := "[" + googleSchedulerLocationItem(region) + "]"
				late := initial
				switch fault {
				case "unavailable":
					late = `[{"locationId":"europe-west8"}]`
				case "null":
					late = `null`
				case "malformed":
					late = `{`
				case "duplicate":
					late = "[" + googleSchedulerLocationItem(region) + "," + googleSchedulerLocationItem(region) + "]"
				}
				statuses := []int{200, 200}
				if fault == "denied" {
					statuses[1] = 403
				}
				calls := schedulerLocationPagesFixture(t, reader, []string{`{"locations":` + initial + `}`, `{"locations":` + late + `}`}, statuses)
				scriptResponseSequence(t, sdk, "scheduler_locations_list", initial, late)
				if fault == "denied" {
					scriptResponse(t, sdk, "scheduler_locations_list.2", "sensitive", 23)
				}
				jobCalls, base := 0, reader.base
				reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.URL.Host == "cloudscheduler.googleapis.com" && strings.Contains(req.URL.Path, "/jobs/") {
						jobCalls++
						if req.Method != "GET" || req.URL.Query().Get("fields") != googleBackupSchedulerFields {
							t.Fatal("incorrect scheduler get")
						}
						return inheritedRoleHTTPResponse(req, job, 200), nil
					}
					return base.RoundTrip(req)
				})
				scriptResponse(t, sdk, "scheduler_jobs_describe_ctrldb-example", job, 0)
				common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
				first, err := c.readBackupScheduler(context.Background(), common, region, "ctrldb-example", plan, expected)
				if err != nil || first != want {
					t.Fatal("initial capability/readback", err)
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if fault == "canceled" {
					cancel()
				}
				got, err := c.readBackupScheduler(withFreshReads(ctx), common, region, "ctrldb-example", plan, expected)
				if (err == nil) != (fault == "none") || (err == nil && got != want) || (err != nil && got != (BackupSchedulerObservation{})) {
					t.Fatal("late capability boundary", err)
				}
				log := strings.Join(providerCommandLog(t, sdk), "\n")
				reads := 1
				if fault == "none" {
					reads = 2
				}
				if (native && (jobCalls != reads || strings.Contains(log, "scheduler jobs describe"))) || (!native && strings.Count(log, "scheduler jobs describe") != reads) {
					t.Fatal("job read before supported location")
				}
				lists := 2
				if fault == "canceled" {
					lists = 1
				}
				if native && (*calls != lists || strings.Contains(log, "scheduler locations list")) {
					t.Fatal("fallback/retry", *calls, lists)
				}
				if !native && strings.Count(log, "scheduler locations list") != lists {
					t.Fatal("legacy locations")
				}
				for _, verb := range []string{" create ", " update ", " delete ", " run ", " pause ", " resume "} {
					if strings.Contains(log, verb) {
						t.Fatal("read gained mutation")
					}
				}
			})
		}
	}
}
