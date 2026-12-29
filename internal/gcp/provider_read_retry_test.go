// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

type scriptedTransport struct {
	statuses []int
	calls    int
}

func (s *scriptedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	status := s.statuses[min(s.calls, len(s.statuses)-1)]
	s.calls++
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader("{}")), Request: req}, nil
}

// Live attempt 117: one identity read returned 500 during an ownership
// renewal. Reads are resent at most twice on 500/502/503/504 within their
// deadline; mutations and other statuses keep their single attempt.
func TestProviderReadRetryResendsOnlyTransientlyFailedReads(t *testing.T) {
	cases := []struct {
		name     string
		method   string
		statuses []int
		timeout  time.Duration
		body     bool
		calls    int
		status   int
		waits    []time.Duration
	}{
		{"read recovers", http.MethodGet, []int{500, 200}, time.Minute, false, 2, 200, []time.Duration{time.Second}},
		{"read recovers late", http.MethodGet, []int{503, 502, 200}, time.Minute, false, 3, 200, []time.Duration{time.Second, 2 * time.Second}},
		{"read keeps failing", http.MethodGet, []int{504}, time.Minute, false, 3, 504, []time.Duration{time.Second, 2 * time.Second}},
		{"read refused", http.MethodGet, []int{403, 200}, time.Minute, false, 1, 403, nil},
		{"read not found", http.MethodGet, []int{404, 200}, time.Minute, false, 1, 404, nil},
		{"quota left to callers", http.MethodGet, []int{429, 200}, time.Minute, false, 1, 429, nil},
		{"mutation never resent", http.MethodPost, []int{500, 200}, time.Minute, false, 1, 500, nil},
		{"delete never resent", http.MethodDelete, []int{503, 200}, time.Minute, false, 1, 503, nil},
		{"read with body never resent", http.MethodGet, []int{500, 200}, time.Minute, true, 1, 500, nil},
		{"no room before deadline", http.MethodGet, []int{500, 200}, 500 * time.Millisecond, false, 1, 500, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			base := &scriptedTransport{statuses: c.statuses}
			var waits []time.Duration
			transport := providerReadRetry{base: base, sleep: func(d time.Duration) { waits = append(waits, d) }}
			ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
			defer cancel()
			var body io.Reader
			if c.body {
				body = strings.NewReader("x")
			}
			req, err := http.NewRequestWithContext(ctx, c.method, "https://storage.googleapis.com/storage/v1/b/example", body)
			if err != nil {
				t.Fatal(err)
			}
			response, err := transport.RoundTrip(req)
			if err != nil || response.StatusCode != c.status || base.calls != c.calls || len(waits) != len(c.waits) {
				t.Fatal("unexpected attempts", err, base.calls, waits)
			}
			for i := range waits {
				if waits[i] != c.waits[i] {
					t.Fatal("unexpected wait", waits)
				}
			}
		})
	}
}

func TestProviderReadRetryStopsWhenCanceledDuringWait(t *testing.T) {
	base := &scriptedTransport{statuses: []int{500, 200}}
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://storage.googleapis.com/storage/v1/b/example", nil)
	go func() { time.Sleep(100 * time.Millisecond); cancel() }()
	response, err := providerReadRetry{base: base}.RoundTrip(req)
	if err == nil || response != nil || base.calls != 1 {
		t.Fatal("canceled wait resent the read", base.calls, err)
	}
}

type recordingTransport struct {
	statuses []int
	bodies   []string
}

func (s *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	s.bodies = append(s.bodies, string(body))
	status := s.statuses[min(len(s.bodies)-1, len(s.statuses)-1)]
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader("{}")), Request: req}, nil
}

// Live attempt 126: one Policy Troubleshooter call returned 503. The two POST
// methods that only read are resent with their identical body; a
// Troubleshooter resend takes a pacer permit; other POSTs keep one attempt.
func TestProviderReadRetryResendsReadOnlyPOST(t *testing.T) {
	saved := sharedTroubleshooterPacer
	sharedTroubleshooterPacer = &troubleshooterPacer{window: time.Hour, limit: 1000}
	t.Cleanup(func() { sharedTroubleshooterPacer = saved })
	const body = `{"accessTuple":{"permission":"storage.objects.get"}}`
	cases := []struct {
		name    string
		url     string
		project string
		calls   int
		status  int
		permits int
	}{
		{"troubleshoot recovers", "https://policytroubleshooter.googleapis.com/v3beta/iam:troubleshoot?alt=json", "example-project", 2, 200, 1},
		{"getIamPolicy recovers", "https://cloudresourcemanager.googleapis.com/v1/projects/example-project:getIamPolicy?alt=json", "", 2, 200, 0},
		{"troubleshoot without quota project", "https://policytroubleshooter.googleapis.com/v3beta/iam:troubleshoot", "", 1, 503, 0},
		{"other troubleshooter path", "https://policytroubleshooter.googleapis.com/v3/iam:troubleshoot", "example-project", 1, 503, 0},
		{"setIamPolicy never resent", "https://cloudresourcemanager.googleapis.com/v1/projects/example-project:setIamPolicy", "", 1, 503, 0},
		{"plain http never resent", "http://cloudresourcemanager.googleapis.com/v1/projects/example-project:getIamPolicy", "", 1, 503, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sharedTroubleshooterPacer = &troubleshooterPacer{window: time.Hour, limit: 1000}
			base := &recordingTransport{statuses: []int{503, 200}}
			transport := providerReadRetry{base: base, sleep: func(time.Duration) {}}
			req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, c.url, strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			if c.project != "" {
				req.Header.Set("X-Goog-User-Project", c.project)
			}
			response, err := transport.RoundTrip(req)
			if err != nil || response.StatusCode != c.status || len(base.bodies) != c.calls {
				t.Fatal("unexpected attempts", err, base.bodies)
			}
			for _, sent := range base.bodies {
				if sent != body {
					t.Fatal("resent body differs", base.bodies)
				}
			}
			permits := 0
			if q := sharedTroubleshooterPacer.projects[c.project]; q != nil {
				permits = len(q.issued)
			}
			if permits != c.permits {
				t.Fatal("pacer permits", permits)
			}
		})
	}
}

func TestProviderReadRetryRefusesOversizedReadPOST(t *testing.T) {
	base := &recordingTransport{statuses: []int{200}}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://cloudresourcemanager.googleapis.com/v1/projects/example-project:getIamPolicy", strings.NewReader(strings.Repeat("x", providerReadPOSTBodyLimit+1)))
	if response, err := (providerReadRetry{base: base}).RoundTrip(req); err == nil || response != nil || len(base.bodies) != 0 {
		t.Fatal("oversized read POST was sent")
	}
}

func TestProviderReadRetryStopsWhenTroubleshooterPermitUnavailable(t *testing.T) {
	saved := sharedTroubleshooterPacer
	sharedTroubleshooterPacer = &troubleshooterPacer{window: time.Hour, limit: 1}
	t.Cleanup(func() { sharedTroubleshooterPacer = saved })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if sharedTroubleshooterPacer.wait(ctx, "example-project") != nil {
		t.Fatal("first permit refused")
	}
	base := &recordingTransport{statuses: []int{503, 200}}
	short, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	req, _ := http.NewRequestWithContext(short, http.MethodPost, "https://policytroubleshooter.googleapis.com/v3beta/iam:troubleshoot", strings.NewReader("{}"))
	req.Header.Set("X-Goog-User-Project", "example-project")
	response, err := providerReadRetry{base: base, sleep: func(time.Duration) {}}.RoundTrip(req)
	if err == nil || response != nil || len(base.bodies) != 1 {
		t.Fatal("resent without a pacer permit", len(base.bodies), err)
	}
}

// hangingTransport answers attempts listed in hang only when their context
// ends; other attempts answer 200 with a body whose reads fail once the
// attempt's context has ended.
type hangingTransport struct {
	mu    sync.Mutex
	hang  map[int]bool
	calls int
}

type contextBody struct {
	ctx    context.Context
	reader io.Reader
}

func (b contextBody) Read(p []byte) (int, error) {
	if err := b.ctx.Err(); err != nil {
		return 0, err
	}
	return b.reader.Read(p)
}

func (contextBody) Close() error { return nil }

func (s *hangingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	s.mu.Lock()
	call := s.calls
	s.calls++
	s.mu.Unlock()
	if s.hang[call] || s.hang[-1] {
		<-req.Context().Done()
		return nil, req.Context().Err()
	}
	return &http.Response{StatusCode: 200, Body: contextBody{req.Context(), strings.NewReader("{}")}, Request: req}, nil
}

// Live attempts 159 and 160: one read each received no answer for 30 s. A read
// attempt without response headers within the limit is abandoned and resent;
// the caller's own deadline and every mutation keep their single attempt.
func TestProviderReadRetryResendsHungReads(t *testing.T) {
	read := func(ctx context.Context) *http.Request {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.googleapis.com/oauth2/v2/userinfo", nil)
		return req
	}
	t.Run("hung then answered", func(t *testing.T) {
		base := &hangingTransport{hang: map[int]bool{0: true}}
		var waits []time.Duration
		transport := providerReadRetry{base: base, headerLimit: 50 * time.Millisecond, sleep: func(d time.Duration) { waits = append(waits, d) }}
		response, err := transport.RoundTrip(read(context.Background()))
		if err != nil || response == nil || response.StatusCode != 200 || base.calls != 2 || len(waits) != 1 || waits[0] != time.Second {
			t.Fatal("hung read was not resent once", base.calls, waits, err)
		}
		time.Sleep(100 * time.Millisecond) // past the limit: the answered attempt's body stays readable
		body, err := io.ReadAll(response.Body)
		if err != nil || string(body) != "{}" || response.Body.Close() != nil {
			t.Fatal("answered body was cancelled by the attempt limit", err)
		}
	})
	t.Run("always hung", func(t *testing.T) {
		base := &hangingTransport{hang: map[int]bool{-1: true}}
		transport := providerReadRetry{base: base, headerLimit: 20 * time.Millisecond, sleep: func(time.Duration) {}}
		response, err := transport.RoundTrip(read(context.Background()))
		if !errors.Is(err, errProviderReadHung) || response != nil || base.calls != 3 {
			t.Fatal("hung read was not bounded to three attempts", base.calls, err)
		}
	})
	t.Run("caller deadline first", func(t *testing.T) {
		base := &hangingTransport{hang: map[int]bool{-1: true}}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		transport := providerReadRetry{base: base, headerLimit: time.Second, sleep: func(time.Duration) {}}
		response, err := transport.RoundTrip(read(ctx))
		if !errors.Is(err, context.DeadlineExceeded) || response != nil || base.calls != 1 {
			t.Fatal("caller deadline was resent", base.calls, err)
		}
	})
	t.Run("mutation not bounded", func(t *testing.T) {
		base := &hangingTransport{hang: map[int]bool{-1: true}}
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://storage.googleapis.com/upload/storage/v1/b/example/o", strings.NewReader("{}"))
		transport := providerReadRetry{base: base, headerLimit: 10 * time.Millisecond, sleep: func(time.Duration) {}}
		response, err := transport.RoundTrip(req)
		if !errors.Is(err, context.DeadlineExceeded) || response != nil || base.calls != 1 {
			t.Fatal("mutation was limited or resent", base.calls, err)
		}
	})
}

type connectTimeoutError struct{}

func (connectTimeoutError) Error() string   { return "net/http: TLS handshake timeout" }
func (connectTimeoutError) Timeout() bool   { return true }
func (connectTimeoutError) Temporary() bool { return true }

// connectTimeoutTransport fails the first `failures` attempts with a
// connection timeout, then answers 200.
type connectTimeoutTransport struct {
	failures, calls int
	methods         []string
}

func (s *connectTimeoutTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	s.calls++
	s.methods = append(s.methods, req.Method)
	if s.calls <= s.failures {
		return nil, connectTimeoutError{}
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{}")), Request: req}, nil
}

// Live attempt 168: one userinfo read spent the whole TLS handshake limit and
// stopped the restore. A read whose connection timed out is resent; a
// mutation keeps its single attempt; a read that keeps timing out stops after
// three attempts with the timeout.
func TestProviderReadRetryResendsConnectTimeouts(t *testing.T) {
	get := func() *http.Request {
		req, _ := http.NewRequest(http.MethodGet, "https://www.googleapis.com/oauth2/v2/userinfo", nil)
		return req
	}
	t.Run("timed out then answered", func(t *testing.T) {
		base := &connectTimeoutTransport{failures: 1}
		var waits []time.Duration
		response, err := providerReadRetry{base: base, sleep: func(d time.Duration) { waits = append(waits, d) }}.RoundTrip(get())
		if err != nil || response == nil || response.StatusCode != 200 || base.calls != 2 || len(waits) != 1 || waits[0] != time.Second {
			t.Fatal("connect timeout was not resent once", base.calls, waits, err)
		}
		_ = response.Body.Close()
	})
	t.Run("always timing out", func(t *testing.T) {
		base := &connectTimeoutTransport{failures: 100}
		response, err := providerReadRetry{base: base, sleep: func(time.Duration) {}}.RoundTrip(get())
		var timeout connectTimeoutError
		if !errors.As(err, &timeout) || response != nil || base.calls != 3 {
			t.Fatal("connect timeouts were not bounded to three attempts", base.calls, err)
		}
	})
	t.Run("mutation not resent", func(t *testing.T) {
		base := &connectTimeoutTransport{failures: 1}
		req, _ := http.NewRequest(http.MethodDelete, "https://iam.googleapis.com/v1/projects/-/serviceAccounts/1", nil)
		response, err := providerReadRetry{base: base, sleep: func(time.Duration) {}}.RoundTrip(req)
		if err == nil || response != nil || base.calls != 1 {
			t.Fatal("mutation resent after a connect timeout", base.calls, err)
		}
	})
	t.Run("caller deadline is not a connect timeout", func(t *testing.T) {
		if providerReadConnectTimeout(context.DeadlineExceeded) || providerReadConnectTimeout(errors.New("other")) || !providerReadConnectTimeout(connectTimeoutError{}) {
			t.Fatal("connect timeout classification")
		}
	})
}
