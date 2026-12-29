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

func googleExecutionItemFixture(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("testdata/bootstrap_execution_sdk_compatibility.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Cases []struct{ Input []json.RawMessage }
	}
	if err := json.Unmarshal(raw, &fixture); err != nil || len(fixture.Cases) == 0 || len(fixture.Cases[0].Input) != 1 {
		t.Fatal("missing SDK input", err)
	}
	encoded, err := json.Marshal(fixture.Cases[0].Input[0])
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func TestGoogleRunExecutionsRejectMalformedItems(t *testing.T) {
	item := googleExecutionItemFixture(t)
	for _, test := range []struct{ name, before, after string }{
		{"foreign job", `"run.googleapis.com/job":"example-job"`, `"run.googleapis.com/job":"foreign-job"`},
		{"foreign namespace", `"namespace":"example-project"`, `"namespace":"foreign-project"`},
		{"foreign name", `"name":"example-job-a"`, `"name":"foreign-job-a"`},
		{"metadata alias", `"metadata":`, `"Metadata":`},
		{"generation alias", `"generation":1`, `"Generation":1`},
		{"generation null", `"generation":1`, `"generation":null`},
		{"generation zero", `"generation":1`, `"generation":0`},
		{"overflow", `"generation":1`, `"generation":"9223372036854775808"`},
		{"ambiguous integer", `"generation":1`, `"generation":"01"`},
		{"fraction", `"generation":1`, `"generation":1.5`},
		{"status alias", `"observedGeneration":1`, `"ObservedGeneration":1`},
		{"status null", `"runningCount":0`, `"runningCount":null`},
		{"condition alias", `"type":"Completed"`, `"Type":"Completed"`},
		{"unknown condition", `"type":"Completed"`, `"type":"Completed","unknown":false`},
		{"duplicate condition", `"type":"Completed"`, `"type":"Started"`},
		{"null condition status", `"status":"True"`, `"status":null`},
		{"unknown condition status", `"status":"True"`, `"status":"Maybe"`},
		{"null labels", `"labels":{"run.googleapis.com/job":"example-job"}`, `"labels":null`},
		{"null label value", `"run.googleapis.com/job":"example-job"`, `"run.googleapis.com/job":null`},
		{"unknown item", `"metadata":`, `"metadata status":{},"metadata":`},
		{"duplicate key", `"generation":1`, `"generation":1,"generation":1`},
		{"invalid sorting time", `"lastTransitionTime":"2026-01-01T00:01:00Z"`, `"lastTransitionTime":"not-a-time"`},
		{"surrogate", `"name":"example-job-a"`, `"name":"example-job-\ud800"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			bad := strings.Replace(item, test.before, test.after, 1)
			if bad == item {
				t.Fatal("fixture edit did not apply")
			}
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			calls := runExecutionPagesFixture(t, r, []string{`{"items":[` + bad + `]}`}, nil, "example-job")
			raw, err := r.runExecutions(context.Background(), runExecutionTarget())
			if err == nil || len(raw) != 0 || *calls != 1 {
				t.Fatal("malformed execution accepted", err)
			}
		})
	}
	for _, mode := range []string{"duplicate UID", "duplicate name"} {
		t.Run(mode, func(t *testing.T) {
			second := strings.Replace(item, "example-job-a", "example-job-b", 1)
			if mode == "duplicate name" {
				second = strings.Replace(item, "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", 1)
			}
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			calls := runExecutionPagesFixture(t, r, []string{`{"items":[` + item + `],"metadata":{"continue":"next"}}`, `{"items":[` + second + `]}`}, nil, "example-job")
			raw, err := r.runExecutions(context.Background(), runExecutionTarget())
			if err == nil || len(raw) != 0 || *calls != 2 {
				t.Fatal("duplicate execution accepted", err)
			}
		})
	}
}

func googleExecutionHTTPRequest(t *testing.T) *http.Request {
	t.Helper()
	q := url.Values{"fields": {googleRunExecutionsProjection}, "alt": {"json"}, "prettyPrint": {"false"}, "limit": {"100"}, "labelSelector": {"run.googleapis.com/job = example-job"}}
	req, err := http.NewRequest("GET", "https://us-central1-run.googleapis.com/apis/run.googleapis.com/v1/namespaces/example-project/executions?"+q.Encode(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func TestGoogleRunExecutionsClosedRequestBoundary(t *testing.T) {
	for _, mode := range []string{"host", "host header", "scheme", "path", "method", "body", "range", "override", "conditional", "query", "duplicate query", "fields", "limit", "job", "token", "invalid query", "fragment", "userinfo"} {
		t.Run(mode, func(t *testing.T) {
			req := googleExecutionHTTPRequest(t)
			switch mode {
			case "host":
				req.URL.Host = "foreign.invalid"
			case "host header":
				req.Host = "foreign.invalid"
			case "scheme":
				req.URL.Scheme = "http"
			case "path":
				req.URL.Path += "/foreign"
			case "method":
				req.Method = "POST"
			case "body":
				req.Body = io.NopCloser(strings.NewReader("{}"))
			case "range":
				req.Header.Set("Range", "bytes=0-10")
			case "override":
				req.Header.Set("X-HTTP-Method-Override", "DELETE")
			case "conditional":
				req.Header.Set("If-None-Match", "etag")
			case "query":
				req.URL.RawQuery += "&filter=anything"
			case "duplicate query":
				req.URL.RawQuery += "&limit=100"
			case "fields":
				req.URL.RawQuery = strings.ReplaceAll(req.URL.RawQuery, "fields=", "fields=extra")
			case "limit":
				req.URL.RawQuery = strings.ReplaceAll(req.URL.RawQuery, "limit=100", "limit=1")
			case "job":
				req.URL.RawQuery = strings.ReplaceAll(req.URL.RawQuery, "example-job", "foreign-job")
			case "token":
				req.URL.RawQuery += "&continue=foreign"
			case "invalid query":
				req.URL.RawQuery += "&x=%zz"
			case "fragment":
				req.URL.Fragment = "foreign"
			case "userinfo":
				req.URL.User = url.User("foreign")
			}
			transport := &googleRunExecutionsHTTP{target: runExecutionTarget(), dispatched: map[string]bool{}, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unsafe request dispatched"); return nil, nil })}
			if _, err := transport.RoundTrip(req); err == nil {
				t.Fatal("unsafe capability accepted")
			}
		})
	}
	for _, mode := range []string{"replay", "aggregate"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			transport := &googleRunExecutionsHTTP{target: runExecutionTarget(), dispatched: map[string]bool{}, base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				return inheritedRoleHTTPResponse(req, `{}`, 200), nil
			})}
			if mode == "aggregate" {
				transport.bytes = readStdoutLimit - 3
			}
			req := googleExecutionHTTPRequest(t)
			res, err := transport.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = res.Body.Close()
			want := 1
			if mode == "aggregate" {
				transport.token = "next"
				req.URL.RawQuery += "&continue=next"
				want = 2
			}
			if res, err = transport.RoundTrip(req); err == nil || res != nil || calls != want {
				t.Fatal("replay/aggregate bound failed", err, calls)
			}
		})
	}
}

func TestGoogleRunExecutionsHTTPS(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline", "body cancellation"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				if req.Method != "GET" || !strings.HasSuffix(req.URL.Path, "/executions") || req.URL.Query().Get("limit") != "100" {
					t.Error("bad HTTPS request")
					w.WriteHeader(400)
					return
				}
				switch mode {
				case "redirect":
					w.Header().Set("Location", "https://foreign.invalid/sensitive")
					w.WriteHeader(302)
				case "deadline":
					<-req.Context().Done()
				case "body cancellation":
					_, _ = io.WriteString(w, `{"items":[`)
					w.(http.Flusher).Flush()
					<-req.Context().Done()
				default:
					_, _ = io.WriteString(w, `{}`)
				}
			}))
			defer server.Close()
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			transport := server.Client().Transport.(*http.Transport).Clone()
			transport.TLSClientConfig.ServerName = "127.0.0.1"
			transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "us-central1-run.googleapis.com" {
					return transport.RoundTrip(req)
				}
				return base.RoundTrip(req)
			})
			r.closeIdle = transport.CloseIdleConnections
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			started := time.Now()
			raw, err := r.runExecutions(ctx, runExecutionTarget())
			if mode == "success" {
				if err != nil || string(raw) != "[]" {
					t.Fatal("HTTPS read failed", err)
				}
			} else if err == nil || len(raw) != 0 {
				t.Fatal("interrupted/redirected evidence accepted")
			}
			if calls.Load() != 1 || time.Since(started) > time.Second {
				t.Fatal("retry or cancellation lost", calls.Load())
			}
		})
	}
}
