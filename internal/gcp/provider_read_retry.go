// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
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
// against the same quota window as first attempts. A read attempt that receives
// no response headers within providerReadHeaderLimit is abandoned and resent the
// same way, as is a read whose connection timed out before it was sent (dial
// or TLS handshake). Every other method, status and error is returned from the single
// attempt unchanged: mutations are never resent. Live attempt 117 (10 Dec 2026) stopped when one identity read during
// an ownership renewal returned 500 after 12 s; live attempt 126 (11 Dec 2026)
// stopped when one of 287 Troubleshooter calls returned 503 after 4.3 s.
type providerReadRetry struct {
	base        http.RoundTripper
	sleep       func(time.Duration) // tests replace the wait
	headerLimit time.Duration       // tests shorten providerReadHeaderLimit
}

var providerReadRetryDelays = []time.Duration{time.Second, 2 * time.Second}

// providerReadHeaderLimit bounds one read attempt's wait for response headers.
// A read that has not started answering by then is abandoned and resent like
// a 5xx answer. The slowest successful read in about 176,000 live reads took
// 20.7 s end to end and four exceeded 12 s; 14 s plus the 1 s wait leaves a
// second attempt inside the clients' 30 s timeout. Live attempts 159 and 160
// (16 Dec 2026) each stopped when one read (userinfo; router getNatIpInfo)
// received no answer for 30 s.
const providerReadHeaderLimit = 14 * time.Second

var errProviderReadHung = errors.New("provider read received no response headers within the attempt limit")

// providerReadBody releases an attempt's context when its body is closed.
type providerReadBody struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *providerReadBody) Close() error {
	err := b.ReadCloser.Close()
	b.cancel()
	return err
}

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

// providerReadConnectTimeout reports a transport timeout that ended the
// attempt before any response: the dialer's connect timeout or the client's
// TLS handshake timeout. Live attempt 168 (18 Dec 2026) stopped its restore
// when one userinfo read spent the whole 10 s TLS handshake limit; nothing
// answered, so a read is resent like one that received no headers.
func providerReadConnectTimeout(err error) bool {
	var timeout net.Error
	return errors.As(err, &timeout) && timeout.Timeout() && !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled)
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
	limit := t.headerLimit
	if limit <= 0 {
		limit = providerReadHeaderLimit
	}
	// send bounds one attempt's wait for response headers. hung reports that
	// this transport's own limit, not the caller's context, ended the attempt.
	send := func() (response *http.Response, err error, hung bool) {
		ctx, cancel := context.WithCancel(req.Context())
		next := req.Clone(ctx)
		if body != nil {
			next.Body = io.NopCloser(bytes.NewReader(body))
			next.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
			next.ContentLength = int64(len(body))
		}
		timer := time.AfterFunc(limit, cancel)
		response, err = t.base.RoundTrip(next)
		if !timer.Stop() {
			if response != nil && response.Body != nil {
				_ = response.Body.Close()
			}
			cancel()
			if req.Context().Err() != nil {
				return nil, req.Context().Err(), false
			}
			return nil, errProviderReadHung, true
		}
		if err != nil || response == nil || response.Body == nil {
			cancel()
			// A connection that timed out before the request went out (dial
			// or TLS handshake) is resent like a hung read.
			return response, err, err != nil && req.Context().Err() == nil && providerReadConnectTimeout(err)
		}
		response.Body = &providerReadBody{ReadCloser: response.Body, cancel: cancel}
		return response, nil, false
	}
	response, err, hung := send()
	for _, delay := range providerReadRetryDelays {
		if req.Context().Err() != nil || (!hung && (err != nil || response == nil || !providerReadRetryable(response.StatusCode))) {
			return response, err
		}
		if deadline, ok := req.Context().Deadline(); ok && !time.Now().Add(delay).Before(deadline) {
			return response, err
		}
		if response != nil && response.Body != nil {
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
		response, err, hung = send()
	}
	return response, err
}
