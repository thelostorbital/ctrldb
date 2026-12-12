// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

// providerTraceHTTP records one forensic trace line per HTTP request that an
// official Google client sends, when the operator enabled the provider trace.
// It is the innermost transport of every official client, so it sees each
// page, retry-free dispatch and readback exactly as sent. It records only the
// method, host, path (any segment naming a principal replaced), query keys
// without their values, status, duration and failure kind. Request and
// response bodies, header values and credentials are never read or recorded,
// and tracing never changes the request or its outcome.
type providerTraceHTTP struct {
	base http.RoundTripper
}

const providerTraceHTTPPath = "google-http"

func (t providerTraceHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	if !providerTraceEnabled() {
		return t.base.RoundTrip(req)
	}
	started := time.Now()
	resp, err := t.base.RoundTrip(req)
	status := 0
	if resp != nil {
		status = resp.StatusCode
	}
	traceProviderHTTP(req, status, started, err)
	return resp, err
}

// traceProviderHTTP appends the record for one request. A request without a
// URL is recorded by method only.
func traceProviderHTTP(req *http.Request, status int, started time.Time, err error) {
	command := []string{req.Method}
	if req.URL != nil {
		command = append(command, req.URL.Host+redactTracePath(req.URL.EscapedPath()))
		if keys := traceQueryKeys(req.URL.Query()); keys != "" {
			command = append(command, "query-keys:"+keys)
		}
	}
	mutation := ""
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		mutation = req.Method
	}
	result := runner.Result{ExitCode: 0}
	switch {
	case err != nil:
		result.ExitCode = -1
	case status < 200 || status > 299:
		result.ExitCode = status
	}
	var traceErr error
	switch {
	case err == nil && result.ExitCode != 0:
		traceErr = providerHTTPStatusError(status)
	case err != nil && (errors.Is(err, context.Canceled) || errors.Is(req.Context().Err(), context.Canceled)):
		traceErr = context.Canceled
	case err != nil && (errors.Is(err, context.DeadlineExceeded) || errors.Is(req.Context().Err(), context.DeadlineExceeded)):
		traceErr = context.DeadlineExceeded
	default:
		traceErr = err
	}
	traceProvider(command, mutation, providerTraceHTTPPath, started, result, traceErr)
}

// providerHTTPStatusError marks a completed request whose status was not 2xx;
// the trace records it as failure kind "http-<status>".
type providerHTTPStatusError int

func (e providerHTTPStatusError) Error() string {
	return "provider HTTP status " + strconv.Itoa(int(e))
}

// redactTracePath keeps resource names but replaces any path segment that
// names a person or service account (it contains '@', escaped or not).
func redactTracePath(path string) string {
	segments := strings.Split(path, "/")
	for i, segment := range segments {
		if strings.Contains(segment, "@") || strings.Contains(strings.ToLower(segment), "%40") {
			segments[i] = "<principal>"
		}
	}
	return strings.Join(segments, "/")
}

// traceQueryKeys returns the sorted parameter names; values (filters, page
// tokens, names) stay out of the trace.
func traceQueryKeys(values map[string][]string) string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key+"("+strconv.Itoa(len(values[key]))+")")
	}
	slices.Sort(keys)
	return strings.Join(keys, ",")
}
