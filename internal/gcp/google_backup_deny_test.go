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
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func googleDenyFixture(t *testing.T, raw string, status int) (*googleIdentityReader, *int) {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if !strings.HasPrefix(req.URL.Path, "/v2/") {
			return base.RoundTrip(req)
		}
		*calls++
		if *calls > 1 || req.Method != "GET" || req.URL.Host != "iam.googleapis.com" || req.URL.EscapedPath() != "/v2/"+strings.ReplaceAll(googleDenyTarget().name(), "%", "%25") || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
			t.Fatal("unbound or repeated policy read")
		}
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
	})
	return r, calls
}
func googleDenyTarget() googleBackupDenyTarget {
	return googleBackupDenyTarget{ancestryIdentity(), "fictional-policy"}
}
func TestGoogleBackupDenyPreservesCanonicalPolicy(t *testing.T) {
	for _, class := range []string{BackupHome, BackupDR} {
		request := backupDenyFixture(t, class)
		request.ProjectNumber = "123456789"
		request.PolicyID = googleDenyTarget().PolicyID
		policy, err := RenderBackupDenyPolicy(request)
		if err != nil {
			t.Fatal(err)
		}
		wire := backupPolicyResponse(t, policy)
		raw, _ := json.Marshal(wire)
		r, calls := googleDenyFixture(t, string(raw), 200)
		got, err := r.backupDenyPolicy(context.Background(), googleDenyTarget())
		if err != nil || string(got) != string(raw) || *calls != 1 {
			t.Fatal("raw policy changed", err)
		}
		now := time.Date(2026, 9, 18, 0, 1, 0, 0, time.UTC)
		before, err := policy.Compare(raw, wire["uid"].(string), now)
		if err != nil {
			t.Fatal(err)
		}
		after, err := policy.Compare(got, wire["uid"].(string), now)
		if err != nil || before != after {
			t.Fatal("canonical policy changed", err)
		}
	}
}
func TestGoogleBackupDenyRejectsFailuresWithoutRetry(t *testing.T) {
	good := `{"name":"` + googleDenyTarget().name() + `","kind":"DenyPolicy"}`
	for _, raw := range []string{`null`, `{}`, `[]`, good + `{}`, strings.Replace(good, `"name":`, `"name":"duplicate","name":`, 1), strings.Replace(good, "fictional-policy", "other-policy", 1), strings.Repeat(" ", (64<<10)+1)} {
		r, calls := googleDenyFixture(t, raw, 200)
		got, err := r.backupDenyPolicy(context.Background(), googleDenyTarget())
		if err == nil || len(got) != 0 || *calls != 1 {
			t.Fatal("invalid policy accepted")
		}
	}
	for _, code := range []int{302, 401, 403, 404, 503} {
		r, calls := googleDenyFixture(t, `{"error":{"message":"sensitive"}}`, code)
		got, err := r.backupDenyPolicy(context.Background(), googleDenyTarget())
		if err == nil || len(got) != 0 || *calls != 1 || strings.Contains(err.Error(), "sensitive") {
			t.Fatal("error hidden, leaked, or retried")
		}
	}
}
func TestGoogleBackupDenyRejectsTargetBeforeDispatch(t *testing.T) {
	for _, fault := range []string{"account", "number", "id", "cancel"} {
		r, calls := googleDenyFixture(t, `{}`, 200)
		target := googleDenyTarget()
		ctx, cancel := context.WithCancel(context.Background())
		switch fault {
		case "account":
			target.Identity.Account = "other@example.com"
		case "number":
			target.Identity.ProjectNumber = "987654321"
		case "id":
			target.PolicyID = "../other"
		case "cancel":
			cancel()
		}
		got, err := r.backupDenyPolicy(ctx, target)
		cancel()
		if err == nil || len(got) != 0 || *calls != 0 {
			t.Fatal("invalid identity dispatched")
		}
	}
}

func TestGoogleBackupDenyReuseAndInvalidation(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := 0
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if !strings.HasPrefix(req.URL.Path, "/v2/") {
			return base.RoundTrip(req)
		}
		calls++
		raw, _ := json.Marshal(map[string]string{"name": strings.TrimPrefix(req.URL.Path, "/v2/"), "kind": "DenyPolicy"})
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(raw))), Request: req}, nil
	})
	now := runTestClock()
	c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: func() time.Time { return now }}
	c.reuseIdentities()
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	check := func(ctx context.Context, id string, want int) {
		t.Helper()
		raw, err := c.readBackupDenyPolicy(ctx, common, id)
		if err != nil || len(raw) == 0 || calls != want {
			t.Fatal("reuse mismatch", err, calls, want)
		}
		raw[0] = '!'
	}
	check(context.Background(), "fictional-policy", 1)
	check(context.Background(), "fictional-policy", 1)
	check(context.Background(), "another-policy", 2)
	check(withFreshReads(context.Background()), "fictional-policy", 3)
	noteProviderMutation("network")
	check(context.Background(), "fictional-policy", 4)
	noteProviderMutation("lock")
	check(context.Background(), "fictional-policy", 4)
	now = now.Add(readDedupWindow)
	check(context.Background(), "fictional-policy", 5)
}
func TestGoogleBackupDenyCapability(t *testing.T) {
	for _, fault := range []string{"method", "host", "path", "query", "body", "http", "fragment", "conditional"} {
		endpoint := "https://iam.googleapis.com/v2/" + strings.ReplaceAll(googleDenyTarget().name(), "%", "%25") + "?%24alt=json%3Benum-encoding%3Dint"
		method := "GET"
		var body io.Reader
		switch fault {
		case "method":
			method = "DELETE"
		case "host":
			endpoint = strings.Replace(endpoint, "iam.googleapis.com", "foreign.invalid", 1)
		case "path":
			endpoint = strings.ReplaceAll(endpoint, "%252F", "%2F")
		case "query":
			endpoint += "&pageToken=other"
		case "body":
			body = strings.NewReader(`{}`)
		case "http":
			endpoint = strings.Replace(endpoint, "https:", "http:", 1)
		case "fragment":
			endpoint += "#fragment"
		}
		guard := &googleBackupDenyHTTP{target: googleDenyTarget(), base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unsafe dispatch"); return nil, nil })}
		req, _ := http.NewRequest(method, endpoint, body)
		if fault == "conditional" {
			req.Header.Set("If-None-Match", "stale")
		}
		if _, err := guard.RoundTrip(req); err == nil {
			t.Fatal("unsafe capability accepted")
		}
	}
}
func TestGoogleBackupDenyHTTPSCancellationAndRedirect(t *testing.T) {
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
				_, _ = io.WriteString(w, `{"name":"`+googleDenyTarget().name()+`","kind":"DenyPolicy"}`)
			}))
			defer server.Close()
			transport := server.Client().Transport.(*http.Transport).Clone()
			transport.TLSClientConfig.ServerName = "127.0.0.1"
			transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if strings.HasPrefix(req.URL.Path, "/v2/") {
					return transport.RoundTrip(req)
				}
				return base.RoundTrip(req)
			})
			r.closeIdle = transport.CloseIdleConnections
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			started := time.Now()
			raw, e := r.backupDenyPolicy(ctx, googleDenyTarget())
			if (mode == "success" && (e != nil || len(raw) == 0)) || (mode != "success" && (e == nil || len(raw) != 0)) || calls.Load() != 1 || time.Since(started) > time.Second {
				t.Fatal("HTTPS boundary failed", e)
			}
		})
	}
}

// The caller reads the provider's exact policy through the official client and
// never falls back after a provider failure.
func TestGoogleBackupDenyCallerNeverFallsBack(t *testing.T) {
	c, sdk := testReadClient(t, "valid", 5*time.Second)
	request := backupDenyFixture(t, BackupHome)
	request.ProjectNumber = "123456789"
	request.PolicyID = googleDenyTarget().PolicyID
	policy, err := RenderBackupDenyPolicy(request)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(backupPolicyResponse(t, policy))
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: request.ProjectNumber}
	r, calls := googleDenyFixture(t, string(raw), 200)
	c.googleIdentity = r
	got, err := c.readBackupDenyPolicy(context.Background(), common, request.PolicyID)
	if err != nil || string(got) != string(raw) || *calls != 1 {
		t.Fatal("caller projection changed", err)
	}
	failed, dispatches := googleDenyFixture(t, `{"error":{"message":"sensitive"}}`, 503)
	c.googleIdentity = failed
	got, err = c.readBackupDenyPolicy(context.Background(), common, request.PolicyID)
	if err == nil || len(got) != 0 || *dispatches != 1 || strings.Contains(err.Error(), "sensitive") {
		t.Fatal("provider failure hidden or leaked")
	}
	if strings.Contains(strings.Join(commandLog(t, sdk), "\n"), "iam policies get ") {
		t.Fatal("legacy fallback dispatched")
	}
}

// Live attempt 165 (17 Dec 2026): one backup deny read answered 429 stopped a
// VM restart before any change. A quota answer is resent with bounded backoff
// (honouring Retry-After); a persistent quota answer still refuses, without
// leaking the provider text.
func TestGoogleBackupDenyResendsQuotaAnswers(t *testing.T) {
	good := `{"name":"` + googleDenyTarget().name() + `","kind":"DenyPolicy"}`
	for name, c := range map[string]struct {
		quota int
		after string
		ok    bool
		calls int
		waits []time.Duration
	}{
		"one quota answer":     {1, "", true, 2, []time.Duration{time.Second}},
		"retry-after honoured": {1, "3", true, 2, []time.Duration{3 * time.Second}},
		"quota persists":       {100, "", false, 6, []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second}},
		"retry-after too long": {1, "32", false, 1, nil},
	} {
		t.Run(name, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			calls := 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if !strings.HasPrefix(req.URL.Path, "/v2/") {
					return base.RoundTrip(req)
				}
				calls++
				if req.Method != "GET" || req.URL.EscapedPath() != "/v2/"+strings.ReplaceAll(googleDenyTarget().name(), "%", "%25") {
					t.Fatal("unbound policy read")
				}
				if calls <= c.quota {
					header := make(http.Header)
					if c.after != "" {
						header.Set("Retry-After", c.after)
					}
					return &http.Response{StatusCode: 429, Header: header, Body: io.NopCloser(strings.NewReader(`{"error":{"code":429,"message":"sensitive"}}`)), Request: req}, nil
				}
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(good)), Request: req}, nil
			})
			var waits []time.Duration
			saved := backupDenyQuotaWait
			backupDenyQuotaWait = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }
			defer func() { backupDenyQuotaWait = saved }()
			got, err := r.backupDenyPolicy(context.Background(), googleDenyTarget())
			if calls != c.calls || !slices.Equal(waits, c.waits) {
				t.Fatal("attempts", calls, waits)
			}
			if c.ok != (err == nil) || (c.ok && string(got) != good) || (err != nil && strings.Contains(err.Error(), "sensitive")) {
				t.Fatal("outcome", err)
			}
		})
	}
}
