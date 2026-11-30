// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
)

func googleBucketItem(name string) string {
	return `{"name":"` + name + `","location":"US-CENTRAL1","generation":"1700000000000000002"}`
}

func bucketPagesFixture(t *testing.T, reader *googleIdentityReader, pages []string, statuses []int) *int {
	t.Helper()
	base := reader.base
	calls := new(int)
	reader.base = identityRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host != "storage.googleapis.com" || request.URL.Path != "/storage/v1/b" {
			return base.RoundTrip(request)
		}
		index := *calls
		*calls++
		if request.Method != "GET" || request.URL.Path != "/storage/v1/b" || request.Header.Get("X-Goog-User-Project") != "example-project" || request.Header.Get("Authorization") != "Bearer fictional-access" || request.URL.Query().Get("fields") != googleBucketsProjection || request.URL.Query().Get("project") != "example-project" || request.URL.Query().Has("filter") || request.URL.Query().Has("returnPartialSuccess") {
			t.Fatal("incorrect bucket request")
		}
		if index >= len(pages) {
			t.Fatal("unexpected bucket retry/page")
		}
		status := 200
		if index < len(statuses) {
			status = statuses[index]
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(pages[index])), Request: request}, nil
	})
	return calls
}

func TestGoogleBucketsPreserveIdentityAndPagination(t *testing.T) {
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	calls := bucketPagesFixture(t, reader, []string{`{"items":[` + googleBucketItem("first-bucket") + `],"nextPageToken":"next"}`, `{"items":[` + googleBucketItem("second-bucket") + `]}`}, nil)
	base := reader.base
	reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "storage.googleapis.com" && *calls == 1 && req.URL.Query().Get("pageToken") != "next" {
			t.Fatal("lost pagination")
		}
		return base.RoundTrip(req)
	})
	c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: runTestClock}
	got, err := c.readBuckets(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"})
	if err != nil || len(got) != 2 || *calls != 2 {
		t.Fatal("incomplete buckets", err)
	}
	if got[0].Kind != observation.ResourceBucket || got[0].Name != "first-bucket" || got[0].Location != "us-central1" || got[0].ImmutableID != "1700000000000000002" || got[0].ProviderID != normalizedProviderID("example-project", observation.ResourceBucket, "global", "first-bucket") {
		t.Fatal("bucket identity changed", got)
	}
}

func TestGoogleBucketsRejectIncompleteOrAmbiguousLists(t *testing.T) {
	item := googleBucketItem("first-bucket")
	for _, test := range []struct {
		name     string
		pages    []string
		statuses []int
	}{
		{"denied", []string{`{"error":{"message":"sensitive text"}}`}, []int{403}},
		{"absent", []string{`{}`}, []int{404}},

		{"quota", []string{`{}`}, []int{429}},
		{"transient", []string{`{}`}, []int{503}},
		{"partial denied", []string{`{"items":[` + item + `],"nextPageToken":"next"}`, `{}`}, []int{200, 403}},
		{"cycle", []string{`{"nextPageToken":"next"}`, `{"nextPageToken":"next"}`}, nil},
		{"duplicate bucket", []string{`{"items":[` + item + `],"nextPageToken":"next"}`, `{"items":[` + item + `]}`}, nil},
		{"partial warning", []string{`{"warning":{"code":"PARTIAL_SUCCESS"}}`}, nil},
		{"contradictory warning", []string{`{"items":[` + item + `],"warning":{"code":"NO_RESULTS_ON_PAGE"}}`}, nil},
		{"null", []string{`null`}, nil},
		{"null items", []string{`{"items":null}`}, nil},
		{"null entry", []string{`{"items":[null]}`}, nil},
		{"null token", []string{`{"nextPageToken":null}`}, nil},
		{"duplicate key", []string{`{"items":[],"items":[]}`}, nil},
		{"unknown", []string{`{"extra":true}`}, nil},
		{"missing name", []string{`{"items":[{"location":"US"}]}`}, nil},
		{"missing location", []string{`{"items":[{"name":"example-bucket"}]}`}, nil},
		{"unknown item", []string{`{"items":[{"name":"example-bucket","location":"US","extra":true}]}`}, nil},
		{"duplicate item field", []string{`{"items":[{"name":"example-bucket","name":"other-bucket","location":"US"}]}`}, nil},
		{"null generation", []string{`{"items":[{"name":"example-bucket","location":"US","generation":null}]}`}, nil},
		{"invalid generation", []string{`{"items":[{"name":"example-bucket","location":"US","generation":"invalid"}]}`}, nil},
		{"overflow generation", []string{`{"items":[{"name":"example-bucket","location":"US","generation":"18446744073709551615"}]}`}, nil},
		{"partial locations", []string{`{"unreachable":["us-central1"]}`}, nil},
		{"trailing", []string{`{} {}`}, nil},
		{"oversized", []string{strings.Repeat(" ", int(readStdoutLimit)+1)}, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			calls := bucketPagesFixture(t, reader, test.pages, test.statuses)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			raw, err := reader.buckets(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
			if err == nil || len(raw) != 0 || strings.Contains(err.Error(), "sensitive") || *calls != len(test.pages) {
				t.Fatalf("invalid bucket list accepted/retried: %v calls=%d", err, *calls)
			}
		})
	}
}

func TestGoogleBucketsEmptyPageAndFreshReads(t *testing.T) {
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	calls := bucketPagesFixture(t, reader, []string{`{"nextPageToken":"next"}`, `{}`, `{"items":[]}`, `{}`, `{}`}, nil)
	now := runTestNow
	c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: func() time.Time { return now }}
	c.reuseIdentities()
	target := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	check := func(ctx context.Context, want int) {
		t.Helper()
		raw, err := c.googleBuckets(ctx, target)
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

func TestGoogleBucketsDeadlineAndIdentity(t *testing.T) {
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
				if req.URL.Host != "storage.googleapis.com" {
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
			raw, err := c.googleBuckets(ctx, target)
			want := 0
			if mode == "deadline" {
				want = 1
			}
			if err == nil || len(raw) != 0 || calls != want || time.Since(start) > time.Second {
				t.Fatal("deadline/identity did not stop bucket observation", err, calls)
			}
		})
	}
}

func TestGoogleBucketsInstalled(t *testing.T) {
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Skip("explicit authorized compatibility target not configured")
	}
	target := googleIdentityTarget{Account: os.Getenv("CTRLDB_TEST_GOOGLE_ACCOUNT"), Project: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT"), ProjectNumber: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT_NUMBER")}
	if target.Account == "" || target.Project == "" || target.ProjectNumber == "" {
		t.Fatal("explicit live identity required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	raw, err := newGoogleIdentityReader(filename).buckets(ctx, target)
	var values []bucketWire
	if err != nil || decodeStrictJSON(raw, &values) != nil || values == nil {
		t.Fatal("official bucket compatibility failed")
	}
}

func TestGoogleBucketsHTTPSCancellationAndRedirect(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				if req.Host != "storage.googleapis.com" || req.URL.Query().Get("fields") != googleBucketsProjection || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Error("bad bucket HTTPS request")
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
				_, _ = io.WriteString(w, `{"items":[`+googleBucketItem("first-bucket")+`]}`)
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
				if req.URL.Host == "storage.googleapis.com" {
					return transport.RoundTrip(req)
				}
				return base.RoundTrip(req)
			})
			reader.closeIdle = transport.CloseIdleConnections
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			started := time.Now()
			raw, err := reader.buckets(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
			if mode == "success" {
				if err != nil || len(raw) == 0 {
					t.Fatal("HTTPS bucket read failed", err)
				}
			} else if err == nil || len(raw) != 0 {
				t.Fatal("redirect/interrupted bucket evidence accepted")
			}
			if calls.Load() != 1 || time.Since(started) > time.Second {
				t.Fatal("bucket HTTPS retry or cancellation lost")
			}
		})
	}
}

func TestGoogleBucketsCapabilityAndAggregateBound(t *testing.T) {
	query := "?project=example-project&fields=items(name,location,generation),nextPageToken&alt=json&prettyPrint=false"
	for _, fault := range []string{"host", "path", "scheme", "project", "fields", "duplicate", "partial", "soft deleted", "filter", "token", "method", "body", "conditional", "invalid query"} {
		t.Run(fault, func(t *testing.T) {
			transport := &googleBucketsHTTP{project: "example-project", base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("capability dispatched"); return nil, nil })}
			req, _ := http.NewRequest("GET", "https://storage.googleapis.com/storage/v1/b"+query, nil)
			switch fault {
			case "host":
				req.URL.Host = "other.invalid"
			case "path":
				req.URL.Path += "/foreign-bucket"
			case "scheme":
				req.URL.Scheme = "http"
			case "project":
				req.URL.RawQuery = strings.ReplaceAll(req.URL.RawQuery, "example-project", "foreign-project")
			case "fields":
				req.URL.RawQuery = strings.ReplaceAll(req.URL.RawQuery, "generation", "metageneration")
			case "duplicate":
				req.URL.RawQuery += "&project=example-project"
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
	transport := &googleBucketsHTTP{project: "example-project", bytes: readStdoutLimit - 3, base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return inheritedRoleHTTPResponse(req, `{}`, 200), nil
	})}
	req, _ := http.NewRequest("GET", "https://storage.googleapis.com/storage/v1/b"+query, nil)
	response, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response, err = transport.RoundTrip(req); err == nil || response != nil || calls != 2 {
		t.Fatal("aggregate bound reset")
	}
}

func TestGoogleBucketsPreserveUnknownGeneration(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	bucketPagesFixture(t, r, []string{`{"items":[{"name":"example-bucket","location":"US"}]}`}, nil)
	c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: runTestClock}
	got, err := c.readBuckets(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"})
	if err != nil || len(got) != 1 || got[0].ImmutableID != "" || got[0].Location != "us" {
		t.Fatal("unknown generation invented", err)
	}
}

func TestGoogleBucketsNoFallback(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	c, _, sdk := googleSnapshotClientFixture(t, r)
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	bucketPagesFixture(t, r, []string{`{"items":[` + googleBucketItem("example-project-ctrldb-state") + `]}`, `{"error":{"message":"sensitive detail"}}`}, []int{200, 403})
	got, err := c.readBuckets(context.Background(), common)
	if err != nil || len(got) != 1 {
		t.Fatal(err)
	}
	if _, err = c.readBuckets(withFreshReads(context.Background()), common); err == nil || strings.Contains(err.Error(), "sensitive detail") {
		t.Fatal("denial accepted or leaked", err)
	}
	if strings.Contains(strings.Join(providerCommandLog(t, sdk), "\n"), "storage ") {
		t.Fatal("native fallback")
	}
	// Without the official identity the read is refused; there is no legacy path.
	c.googleIdentity = nil
	if buckets, err := c.readBuckets(withFreshReads(context.Background()), common); err == nil || len(buckets) != 0 {
		t.Fatal("read without the official identity", err)
	}
	if strings.Contains(strings.Join(providerCommandLog(t, sdk), "\n"), "storage ") {
		t.Fatal("legacy fallback")
	}
}

func TestGoogleBucketsCacheIsolationAndFailure(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	now := runTestNow
	c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: func() time.Time { return now }}
	c.reuseIdentities()
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	base, calls, fail := r.base, 0, false
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "storage.googleapis.com" {
			return base.RoundTrip(req)
		}
		calls++
		if fail {
			return inheritedRoleHTTPResponse(req, `{"error":{"message":"sensitive"}}`, 503), nil
		}
		return inheritedRoleHTTPResponse(req, `{"items":[`+googleBucketItem("example-bucket")+`]}`, 200), nil
	})
	check := func(ctx context.Context, want int, wantError bool) []byte {
		t.Helper()
		raw, err := c.googleBuckets(ctx, common)
		if (err != nil) != wantError || calls != want || (err != nil && (len(raw) != 0 || strings.Contains(err.Error(), "sensitive"))) {
			t.Fatal("cache boundary", calls, want, err)
		}
		if err == nil && string(raw) != "["+googleBucketItem("example-bucket")+"]" {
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
func TestGoogleBucketsAdmission(t *testing.T) {
	for _, fault := range []string{"nil client", "nil context", "zero timeout", "large timeout"} {
		t.Run(fault, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			r.base = identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("invalid admission dispatched"); return nil, nil })
			c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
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
			if raw, err := c.googleBuckets(ctx, commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}); err == nil || len(raw) != 0 {
				t.Fatal("invalid admission")
			}
		})
	}
}
