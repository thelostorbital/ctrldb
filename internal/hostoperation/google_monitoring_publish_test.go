// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func monitoringBody(t *testing.T, series []monitoringSeries) []byte {
	t.Helper()
	b, err := json.Marshal(struct {
		TimeSeries []monitoringSeries `json:"timeSeries"`
	}{series})
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func monitoringTestToken() escrowToken {
	return escrowToken{value: "synthetic-token-only-for-tests", expires: time.Now().Add(time.Hour)}
}

func TestGoogleMonitoringPublicationExactPayloadAndOutcomes(t *testing.T) {
	for _, mode := range []string{"health", "backup-ok", "backup-failed", "zero", "fractions", "negative", "unicode", "count200", "limit", "oversize", "count201", "nan", "inf", "denied", "throttled", "transient", "partial", "extra", "null", "empty", "inner-space", "response-limit", "response-oversize", "lost", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			at := time.Date(2026, 1, 1, 0, 0, 0, 123456789, time.UTC)
			o := monitoringFixture(at)
			series, _ := healthSeries(o, at)
			switch mode {
			case "backup-ok", "backup-failed":
				series = backupOutcomeSeries(o.Resources, mode == "backup-ok", at)
			case "zero":
				series[0].Points[0].Value.DoubleValue = 0
			case "fractions":
				series[0].Points[0].Value.DoubleValue = 1e-12
			case "negative":
				series[0].Points[0].Value.DoubleValue = -7.125
			case "unicode":
				series[0].Metric.Labels["vm"] = "synthetic <>& \u2028 😀"
			case "count200", "count201":
				n := 200
				if mode == "count201" {
					n++
				}
				series = make([]monitoringSeries, n)
				for i := range series {
					series[i] = newSeries(o.Resources, "heartbeat", nil, 0, at)
				}
			case "limit", "oversize":
				series = series[:1]
				series[0].Metric.Labels["padding"] = ""
				size := len(monitoringBody(t, series))
				n := (1 << 20) - size
				if mode == "oversize" {
					n++
				}
				series[0].Metric.Labels["padding"] = strings.Repeat("x", n)
			case "nan":
				series[0].Points[0].Value.DoubleValue = math.NaN()
			case "inf":
				series[0].Points[0].Value.DoubleValue = math.Inf(1)
			}
			var expected []byte
			if mode != "nan" && mode != "inf" {
				expected = monitoringBody(t, series)
			}
			calls := 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			client := &http.Client{Transport: escrowTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				raw, err := io.ReadAll(req.Body)
				if err != nil || !bytes.Equal(raw, expected) || req.URL.String() != "https://monitoring.googleapis.com/v3/projects/example-project/timeSeries" || req.Method != http.MethodPost || len(req.Header) != 2 || req.Header.Get("Authorization") != "Bearer synthetic-token-only-for-tests" || req.Header.Get("Content-Type") != "application/json" || req.GetBody != nil {
					t.Fatal("publication bytes, identity or route changed")
				}
				if _, ok := req.Context().Deadline(); !ok {
					t.Fatal("unbounded mutation")
				}
				status, reply := 200, "{}\n"
				switch mode {
				case "denied":
					status = 403
				case "throttled":
					status = 429
				case "transient":
					status = 503
				case "partial":
					status = 400
					reply = `{"error":{"message":"synthetic private provider diagnostic"}}`
				case "extra":
					reply = `{"extra":true}`
				case "null":
					reply = "null"
				case "empty":
					reply = ""
				case "inner-space":
					reply = "{ }"
				case "response-limit":
					reply = "{}" + strings.Repeat(" ", 4094)
				case "response-oversize":
					reply = "{}" + strings.Repeat(" ", 4095)
				case "lost":
					return nil, errors.New("synthetic private lost response")
				case "canceled":
					cancel()
				}
				return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(reply))}, nil
			})}
			err := writeSeries(ctx, client, monitoringTestToken(), o.Resources.Project, series)
			valid := mode == "health" || mode == "backup-ok" || mode == "backup-failed" || mode == "zero" || mode == "fractions" || mode == "negative" || mode == "unicode" || mode == "count200" || mode == "limit" || mode == "response-limit"
			wantCalls := 1
			if mode == "oversize" || mode == "count201" || mode == "nan" || mode == "inf" {
				wantCalls = 0
			}
			if (err == nil) != valid || calls != wantCalls {
				t.Fatalf("valid=%v err=%v calls=%d want=%d", valid, err, calls, wantCalls)
			}
			if err != nil && err != errMonitoringPublish {
				t.Fatal("provider diagnostic escaped")
			}
		})
	}
}

func TestGoogleMonitoringPublicationAdmission(t *testing.T) {
	for _, mode := range []string{"nil-context", "canceled", "nil-client", "nil-transport", "project", "token", "expired", "empty"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			token := monitoringTestToken()
			project := "example-project"
			series := backupOutcomeSeries(bootIdentityFixture(), true, time.Now())
			calls := 0
			client := &http.Client{Transport: escrowTransport(func(*http.Request) (*http.Response, error) { calls++; return nil, errors.New("unexpected mutation") })}
			switch mode {
			case "nil-context":
				ctx = nil
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "nil-client":
				client = nil
			case "nil-transport":
				client.Transport = nil
			case "project":
				project = "foreign/project"
			case "token":
				token.value = ""
			case "expired":
				token.expires = time.Now()
			case "empty":
				series = nil
			}
			if err := writeSeries(ctx, client, token, project, series); err != errMonitoringPublish || calls != 0 {
				t.Fatal("mutation before admission", calls, err)
			}
		})
	}
}

func TestGoogleMonitoringPublicationWireCancellationAndRedirect(t *testing.T) {
	for _, mode := range []string{"headers", "body", "redirect"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			stopped := make(chan struct{})
			release := make(chan struct{})
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				if r.Host != "monitoring.googleapis.com" || r.Method != "POST" {
					t.Error("wire target changed")
				}
				if mode == "redirect" {
					w.Header().Set("Location", "https://foreign.example.invalid/forbidden")
					w.WriteHeader(307)
					return
				}
				if mode == "body" {
					w.WriteHeader(200)
					w.(http.Flusher).Flush()
				}
				select {
				case <-r.Context().Done():
					close(stopped)
				case <-release:
				}
			}))
			defer server.Close()
			defer close(release)
			client := server.Client()
			tr := client.Transport.(*http.Transport)
			tr.TLSClientConfig.ServerName = "example.com"
			tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				if address != "monitoring.googleapis.com:443" {
					t.Error("endpoint escaped")
					return nil, errMonitoringPublish
				}
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}
			defer client.CloseIdleConnections()
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			if err := writeSeries(ctx, client, monitoringTestToken(), "example-project", backupOutcomeSeries(bootIdentityFixture(), true, time.Now())); err != errMonitoringPublish || calls.Load() != 1 {
				t.Fatal("mutation repeated or uncertain success", err, calls.Load())
			}
			if mode != "redirect" {
				select {
				case <-stopped:
				case <-time.After(time.Second):
					t.Fatal("server did not observe cancellation")
				}
			}
		})
	}
}

func TestGoogleMonitoringPublicationRequestBoundary(t *testing.T) {
	for _, mode := range []string{"method", "host", "path", "query", "duplicate", "fragment", "userinfo", "host-override", "nil-body", "body-change", "body-extra", "body-oversize", "repeat", "expired", "headers"} {
		t.Run(mode, func(t *testing.T) {
			body := monitoringBody(t, backupOutcomeSeries(bootIdentityFixture(), true, time.Now()))
			request, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://monitoring.googleapis.com/v3/projects/example-project/timeSeries?alt=json&prettyPrint=false", bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			tr := &googleMonitoringPublishHTTP{client: &http.Client{Transport: escrowTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if len(r.Header) != 2 || r.Header.Get("Authorization") != "Bearer synthetic-token-only-for-tests" {
					t.Fatal("injected credentials")
				}
				return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}"))}, nil
			})}, token: monitoringTestToken(), path: "/v3/projects/example-project/timeSeries", body: body}
			switch mode {
			case "method":
				request.Method = "GET"
			case "host":
				request.URL.Host = "foreign.example.invalid"
			case "path":
				request.URL.Path = "/v3/projects/foreign-project/timeSeries"
			case "query":
				request.URL.RawQuery += "&key=foreign"
			case "duplicate":
				request.URL.RawQuery += "&alt=json"
			case "fragment":
				request.URL.Fragment = "x"
			case "userinfo":
				request.URL.User = url.User("foreign")
			case "host-override":
				request.Host = "foreign.example.invalid"
			case "nil-body":
				request.Body = nil
			case "body-change":
				request.Body = io.NopCloser(bytes.NewReader(bytes.ReplaceAll(body, []byte(`"doubleValue":0`), []byte(`"doubleValue":1`))))
			case "body-extra":
				request.Body = io.NopCloser(strings.NewReader(`{"timeSeries":[],"extra":true}`))
			case "body-oversize":
				request.Body = io.NopCloser(strings.NewReader(strings.Repeat("x", (1<<20)+2)))
			case "repeat":
				tr.sent = true
			case "expired":
				tr.token.expires = time.Now()
			case "headers":
				request.Header["authorization"] = []string{"foreign"}
				request.Header["x-goog-user-project"] = []string{"foreign"}
				request.Header.Set("X-HTTP-Method-Override", "DELETE")
				request.Header.Set("Cookie", "foreign")
			}
			response, err := tr.RoundTrip(request)
			if response != nil {
				_ = response.Body.Close()
			}
			if mode == "headers" {
				if err != nil || calls != 1 || !tr.complete {
					t.Fatal("original header contract not preserved")
				}
				if _, err = tr.RoundTrip(request); err == nil || calls != 1 {
					t.Fatal("write redispatched")
				}
			} else if err != errMonitoringPublish || calls != 0 || tr.complete {
				t.Fatal("unsafe write dispatched", calls, err)
			}
		})
	}
}
