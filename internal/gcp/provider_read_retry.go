// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"io"
	"net/http"
	"time"
)

// providerReadRetry resends a body-free GET or HEAD that Google answered with
// 500, 502, 503 or 504, at most twice after 1 s and 2 s, and only while the
// request's own deadline leaves room for the wait. Google documents these
// statuses as retryable for idempotent requests; a read changes nothing, so
// resending it cannot duplicate an effect. Every other method, status and
// error is returned from the single attempt unchanged: mutations are never
// resent. Live attempt 117 (10 Dec 2026) stopped when one identity read
// during an ownership renewal returned 500 after 12 s.
type providerReadRetry struct {
	base  http.RoundTripper
	sleep func(time.Duration) // tests replace the wait
}

var providerReadRetryDelays = []time.Duration{time.Second, 2 * time.Second}

func providerReadRetryable(status int) bool {
	switch status {
	case http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

func (t providerReadRetry) RoundTrip(req *http.Request) (*http.Response, error) {
	response, err := t.base.RoundTrip(req)
	if req == nil || (req.Method != http.MethodGet && req.Method != http.MethodHead) || (req.Body != nil && req.Body != http.NoBody) {
		return response, err
	}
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
		response, err = t.base.RoundTrip(req.Clone(req.Context()))
	}
	return response, err
}
