// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func tagBindingsTarget() googleTagBindingsTarget {
	return googleTagBindingsTarget{Identity: ancestryIdentity(), Bucket: "example-backup", Location: "us-central1"}
}
func tagBindingItem(target googleTagBindingsTarget, id string) string {
	raw, _ := json.Marshal(map[string]string{"name": "tagBindings/" + url.PathEscape(target.parent()) + "/" + id, "parent": target.parent(), "tagValue": id})
	return string(raw)
}
func tagBindingsFixture(t *testing.T, pages []string, statuses []int) (*googleIdentityReader, *int) {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path != "/v3/tagBindings" {
			return base.RoundTrip(req)
		}
		i := *calls
		*calls++
		if i >= len(pages) || req.Method != "GET" || req.URL.Host != tagBindingsTarget().host() || req.URL.Query().Get("parent") != tagBindingsTarget().parent() || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
			t.Fatal("unbound or repeated binding read")
		}
		if (i == 0 && req.URL.Query().Get("pageToken") != "") || (i > 0 && req.URL.Query().Get("pageToken") != "next") {
			t.Fatal("wrong page token")
		}
		return &http.Response{StatusCode: statuses[i], Header: make(http.Header), Body: io.NopCloser(strings.NewReader(pages[i])), Request: req}, nil
	})
	return r, calls
}
func TestGoogleTagBindingsPaginationAndEmpty(t *testing.T) {
	item := tagBindingItem(tagBindingsTarget(), "tagValues/456")
	for _, pages := range [][]string{{`{}`}, {`{"tagBindings":[]}`}, {`{"nextPageToken":"next"}`, `{"tagBindings":[` + item + `]}`}, {`{"tagBindings":[` + item + `],"nextPageToken":"next"}`, `{}`}} {
		statuses := make([]int, len(pages))
		for i := range statuses {
			statuses[i] = 200
		}
		r, calls := tagBindingsFixture(t, pages, statuses)
		raw, e := r.tagBindings(context.Background(), tagBindingsTarget())
		expected := "[]"
		if len(pages) > 1 {
			expected = "[" + item + "]"
		}
		if e != nil || string(raw) != expected || *calls != len(pages) {
			t.Fatal("binding pagination changed", e, string(raw))
		}
	}
}
func TestGoogleTagBindingsRejectPartialAmbiguousAndErrors(t *testing.T) {
	item := tagBindingItem(tagBindingsTarget(), "tagValues/456")
	good := `{"tagBindings":[` + item + `]}`
	invalid := []string{`null`, `[]`, `{} {}`, `{"TagBindings":[]}`, `{"tagBindings":null}`, `{"nextPageToken":null}`, `{"unknown":1}`, `{"tagBindings":[],"tagBindings":[]}`, `{"tagBindings":[null]}`, `{"tagBindings":[{}]}`, strings.Replace(good, `"tagValue":`, `"tagValue":"tagValues/999","tagValue":`, 1), strings.Replace(good, `"tagValue":"tagValues/456"`, `"tagValue":null`, 1), strings.Replace(good, `"tagValue":"tagValues/456"`, `"tagValue":"tagKeys/456"`, 1), strings.Replace(good, "example-backup", "foreign-backup", 1), strings.Replace(good, "%2F", "%2f", 1), strings.Replace(good, `"parent":`, `"extra":"x","parent":`, 1), strings.Repeat(" ", int(readStdoutLimit)+1)}
	for i, raw := range invalid {
		r, calls := tagBindingsFixture(t, []string{raw}, []int{200})
		out, e := r.tagBindings(context.Background(), tagBindingsTarget())
		if e == nil || len(out) != 0 || *calls != 1 {
			t.Fatal("invalid binding accepted", i, e, *calls)
		}
	}
	for _, code := range []int{302, 401, 403, 404, 429, 503} {
		r, calls := tagBindingsFixture(t, []string{`{"nextPageToken":"next"}`, `{"error":{"message":"sensitive"}}`}, []int{200, code})
		out, e := r.tagBindings(context.Background(), tagBindingsTarget())
		if e == nil || len(out) != 0 || *calls != 2 || strings.Contains(e.Error(), "sensitive") {
			t.Fatal("partial failure hidden/retried/leaked")
		}
	}
	for _, pages := range [][]string{{`{"nextPageToken":"next"}`, `{"nextPageToken":"next"}`}, {`{"tagBindings":[` + item + `],"nextPageToken":"next"}`, good}} {
		r, calls := tagBindingsFixture(t, pages, []int{200, 200})
		out, e := r.tagBindings(context.Background(), tagBindingsTarget())
		if e == nil || len(out) != 0 || *calls != 2 {
			t.Fatal("duplicate page/binding accepted")
		}
	}
}
func TestGoogleTagBindingsRejectIdentityAndTarget(t *testing.T) {
	for _, fault := range []string{"account", "number", "bucket", "location", "cancel"} {
		r, calls := tagBindingsFixture(t, []string{`{}`}, []int{200})
		target := tagBindingsTarget()
		ctx, cancel := context.WithCancel(context.Background())
		switch fault {
		case "account":
			target.Identity.Account = "other@example.com"
		case "number":
			target.Identity.ProjectNumber = "987654321"
		case "bucket":
			target.Bucket = "other/path"
		case "location":
			target.Location = "us-central1.foreign.invalid"
		case "cancel":
			cancel()
		}
		raw, e := r.tagBindings(ctx, target)
		cancel()
		if e == nil || len(raw) != 0 || *calls != 0 {
			t.Fatal("invalid target dispatched")
		}
	}
}
func TestGoogleTagBindingsCacheIdentityFreshness(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := 0
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path != "/v3/tagBindings" {
			return base.RoundTrip(req)
		}
		calls++
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`)), Request: req}, nil
	})
	now := runTestClock()
	c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: func() time.Time { return now }}
	c.reuseIdentities()
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	check := func(ctx context.Context, bucket, region string, n int) {
		t.Helper()
		raw, e := c.readTagBindings(ctx, common, bucket, region)
		if e != nil || string(raw) != "[]" || calls != n {
			t.Fatal("binding reuse changed", e, calls, n)
		}
		raw[0] = 'X'
	}
	check(context.Background(), "example-backup", "us-central1", 1)
	check(context.Background(), "example-backup", "us-central1", 1)
	check(context.Background(), "example-other", "us-central1", 2)
	check(context.Background(), "example-backup", "us-east1", 3)
	check(withFreshReads(context.Background()), "example-backup", "us-central1", 4)
	noteProviderMutation("network")
	check(context.Background(), "example-backup", "us-central1", 5)
	noteProviderMutation("lock")
	check(context.Background(), "example-backup", "us-central1", 5)
	now = now.Add(readDedupWindow)
	check(context.Background(), "example-backup", "us-central1", 6)
}
func TestGoogleTagBindingsHTTPSCancellationAndRedirect(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				if mode == "redirect" {
					w.Header().Set("Location", "https://foreign.invalid/private")
					w.WriteHeader(302)
					return
				}
				if mode == "deadline" {
					<-req.Context().Done()
					return
				}
				_, _ = io.WriteString(w, `{}`)
			}))
			defer server.Close()
			transport := server.Client().Transport.(*http.Transport).Clone()
			transport.TLSClientConfig.ServerName = "127.0.0.1"
			transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Path == "/v3/tagBindings" {
					return transport.RoundTrip(req)
				}
				return base.RoundTrip(req)
			})
			r.closeIdle = transport.CloseIdleConnections
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			started := time.Now()
			raw, e := r.tagBindings(ctx, tagBindingsTarget())
			if (mode == "success" && (e != nil || string(raw) != "[]")) || (mode != "success" && (e == nil || len(raw) != 0)) || calls.Load() != 1 || time.Since(started) > time.Second {
				t.Fatal("HTTPS boundary failed", e)
			}
		})
	}
}
func TestGoogleTagBindingsCapabilityAndAggregateBound(t *testing.T) {
	for _, fault := range []string{"method", "host", "path", "parent", "token", "query", "body", "http", "fragment", "aggregate"} {
		target := tagBindingsTarget()
		endpoint := "https://" + target.host() + "/v3/tagBindings?alt=json&prettyPrint=false&parent=" + url.QueryEscape(target.parent())
		method := "GET"
		var body io.Reader
		switch fault {
		case "method":
			method = "POST"
		case "host":
			endpoint = strings.Replace(endpoint, target.host(), "foreign.invalid", 1)
		case "path":
			endpoint = strings.Replace(endpoint, "/v3/tagBindings", "/v3/effectiveTags", 1)
		case "parent":
			endpoint = strings.Replace(endpoint, "example-backup", "foreign-backup", 1)
		case "token":
			endpoint += "&pageToken=unseen"
		case "query":
			endpoint += "&parent=duplicate"
		case "body":
			body = strings.NewReader(`{}`)
		case "http":
			endpoint = strings.Replace(endpoint, "https:", "http:", 1)
		case "fragment":
			endpoint += "#fragment"
		}
		calls := 0
		guard := &googleTagBindingsHTTP{target: target, base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			calls++
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`)), Request: req}, nil
		})}
		if fault == "aggregate" {
			guard.bytes = readStdoutLimit - 1
		}
		req, _ := http.NewRequest(method, endpoint, body)
		if _, e := guard.RoundTrip(req); e == nil || (fault != "aggregate" && calls != 0) {
			t.Fatal("unsafe binding request accepted")
		}
	}
}
func TestGoogleTagBindingsInstalled(t *testing.T) {
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	bucket := os.Getenv("CTRLDB_TEST_GOOGLE_TAG_BUCKET")
	region := os.Getenv("CTRLDB_TEST_GOOGLE_TAG_REGION")
	if filename == "" || bucket == "" || region == "" {
		t.Skip("explicit scoped bucket not configured")
	}
	identity := googleIdentityTarget{os.Getenv("CTRLDB_TEST_GOOGLE_ACCOUNT"), os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT"), os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT_NUMBER")}
	if identity.ProjectNumber == "" {
		t.Fatal("numeric identity required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	r := newGoogleIdentityReader(filename)
	raw, e := r.tagBindings(ctx, googleTagBindingsTarget{Identity: identity, Bucket: bucket, Location: region})
	if e != nil {
		t.Fatal("live binding read failed")
	}
	var values []json.RawMessage
	if json.Unmarshal(raw, &values) != nil || values == nil {
		t.Fatal("live binding list invalid")
	}
}
