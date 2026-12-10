// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"io"
	"net/http"
	"strings"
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
