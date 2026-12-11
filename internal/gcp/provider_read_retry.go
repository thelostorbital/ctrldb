// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"regexp"
	"time"
)

// providerReadRetry resends a read that Google answered with 500, 502, 503 or
// 504, at most twice after 1 s and 2 s, and only while the request's own
// deadline leaves room for the wait. A read is a body-free GET or HEAD, or one
// of the two POST methods that only read: Policy Troubleshooter's
// iam:troubleshoot and Resource Manager's project getIamPolicy. Google
// documents these statuses as retryable for idempotent requests; a read
// changes nothing, so resending it cannot duplicate an effect. A read POST is
// resent with its identical body, and a Troubleshooter resend first takes a
// permit from the shared per-project Troubleshooter pacer, so retries count
// against the same quota window as first attempts. Every other method, status
// and error is returned from the single attempt unchanged: mutations are never
// resent. Live attempt 117 (10 Dec 2026) stopped when one identity read during
// an ownership renewal returned 500 after 12 s; live attempt 126 (11 Dec 2026)
// stopped when one of 287 Troubleshooter calls returned 503 after 4.3 s.
type providerReadRetry struct {
	base  http.RoundTripper
	sleep func(time.Duration) // tests replace the wait
}

var providerReadRetryDelays = []time.Duration{time.Second, 2 * time.Second}

// providerReadPOSTBodyLimit bounds the request body kept for a resend; both
// read POSTs send a single small JSON object.
const providerReadPOSTBodyLimit = 64 << 10

var errProviderReadPOSTBody = errors.New("provider read POST body unreadable or too large")

var providerGetIAMPolicyPath = regexp.MustCompile(`^/v1/projects/[a-z0-9-]+:getIamPolicy$`)

const troubleshooterHost = "policytroubleshooter.googleapis.com"

func providerReadRetryable(status int) bool {
	switch status {
	case http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

// providerReadPOST reports whether a POST only reads.
func providerReadPOST(req *http.Request) bool {
	if req.Method != http.MethodPost || req.URL == nil || req.URL.Scheme != "https" || req.Body == nil || req.Body == http.NoBody {
		return false
	}
	switch req.URL.Host {
	case troubleshooterHost:
		return req.URL.EscapedPath() == "/v3beta/iam:troubleshoot" && req.Header.Get("X-Goog-User-Project") != ""
	case "cloudresourcemanager.googleapis.com":
		return providerGetIAMPolicyPath.MatchString(req.URL.EscapedPath())
	}
	return false
}

func (t providerReadRetry) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil {
		return t.base.RoundTrip(req)
	}
	var body []byte
	switch {
	case (req.Method == http.MethodGet || req.Method == http.MethodHead) && (req.Body == nil || req.Body == http.NoBody):
	case providerReadPOST(req):
		read, err := io.ReadAll(io.LimitReader(req.Body, providerReadPOSTBodyLimit+1))
		closeErr := req.Body.Close()
		if err != nil || closeErr != nil || len(read) > providerReadPOSTBodyLimit {
			return nil, errProviderReadPOSTBody
		}
		body = read
	default:
		return t.base.RoundTrip(req)
	}
	send := func(first bool) (*http.Response, error) {
		if first && body == nil {
			return t.base.RoundTrip(req)
		}
		next := req.Clone(req.Context())
		if body != nil {
			next.Body = io.NopCloser(bytes.NewReader(body))
			next.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
			next.ContentLength = int64(len(body))
		}
		return t.base.RoundTrip(next)
	}
	response, err := send(true)
	for _, delay := range providerReadRetryDelays {
		if err != nil || response == nil || !providerReadRetryable(response.StatusCode) || req.Context().Err() != nil {
			return response, err
		}
		if deadline, ok := req.Context().Deadline(); ok && !time.Now().Add(delay).Before(deadline) {
			return response, err
		}
		if response.Body != nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
			_ = response.Body.Close()
		}
		wait := t.sleep
		if wait == nil {
			timer := time.NewTimer(delay)
			select {
			case <-req.Context().Done():
				timer.Stop()
				return nil, req.Context().Err()
			case <-timer.C:
			}
		} else {
			wait(delay)
		}
		if req.URL != nil && req.URL.Host == troubleshooterHost {
			if err := sharedTroubleshooterPacer.wait(req.Context(), req.Header.Get("X-Goog-User-Project")); err != nil {
				return nil, err
			}
		}
		response, err = send(false)
	}
	return response, err
}
