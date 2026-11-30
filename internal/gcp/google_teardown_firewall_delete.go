// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	compute "cloud.google.com/go/compute/apiv1"
	"cloud.google.com/go/compute/apiv1/computepb"
	"github.com/googleapis/gax-go/v2"
	"github.com/thelostorbital/ctrldb/internal/runner"
	"google.golang.org/api/option"
)

func (c *ReadClient) deleteTeardownFirewall(ctx context.Context, runtime sdkRuntime, target teardownTarget) ([]byte, error) {
	if c == nil || c.googleIdentity == nil || ctx == nil || ctx.Err() != nil || !runtime.matches(c.boundary) || target.Kind != "compute-firewall" || !target.validDelete() || sdkCallTimeout <= 0 || sdkCallTimeout > defaultSDKCallTimeout {
		return nil, errTeardown
	}
	request := runner.Request{Executable: c.executable, Environment: append([]runner.EnvironmentVariable(nil), c.environment...), Timeout: sdkCallTimeout, StdoutLimitBytes: teardownDeleteResponseLimit, StderrLimitBytes: 1024}
	environment, err := runner.EnvironmentStrings(request)
	if runner.ValidateRequest(request) != nil || err != nil || request.Executable != c.boundary.configuredExecutable || !equalStrings(environment, c.boundary.environment) {
		return nil, errTeardown
	}
	// Match the legacy all-resource cache invalidation before dispatch, even
	// when credentials, cancellation or the provider later make the outcome unknown.
	noteProviderMutation("all")
	bounded, cancel := context.WithTimeout(ctx, sdkCallTimeout)
	defer cancel()
	return c.googleIdentity.deleteTeardownFirewall(bounded, target)
}

func (r *googleIdentityReader) deleteTeardownFirewall(ctx context.Context, target teardownTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || target.Kind != "compute-firewall" || !target.validDelete() {
		return nil, errTeardown
	}
	identity := googleIdentityTarget{Account: target.Account, Project: target.Project}
	creds, err := r.identityCredentials(ctx, identity)
	if err != nil {
		return nil, errTeardown
	}
	defer r.closeIdle()
	if _, err = r.readWithCredentials(ctx, identity, creds); err != nil {
		return nil, errTeardown
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleTeardownFirewallDeleteHTTP{base: r.base, target: target}
	hc, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{target.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return nil, errTeardown
	}
	hc.Timeout = 20 * time.Second
	hc.CheckRedirect = noGoogleIdentityRedirect
	hc.Transport = googleReadContextHTTP{ctx: ctx, base: hc.Transport}
	client, err := compute.NewFirewallsRESTClient(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, errTeardown
	}
	defer func() { _ = client.Close() }()
	// Retain the full provider response before protobuf decoding discards
	// unknown fields or rejects future enum strings accepted by the SDK.
	_, _ = client.Delete(ctx, &computepb.DeleteFirewallRequest{Project: target.Project, Firewall: target.Name, RequestId: &target.RequestID}, gax.WithRetry(func() gax.Retryer { return nil }), gax.WithTimeout(20*time.Second))
	if ctx.Err() != nil || !transport.observed {
		return bytes.Clone(transport.raw), errTeardown
	}
	return bytes.Clone(transport.raw), nil
}

// This transport issues exactly one mutation. It captures a complete successful
// response before checking cancellation so the caller can journal uncertain results.
type googleTeardownFirewallDeleteHTTP struct {
	base     http.RoundTripper
	target   teardownTarget
	used     atomic.Bool
	observed bool
	raw      []byte
}

func (t *googleTeardownFirewallDeleteHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || t.target.Kind != "compute-firewall" || !t.target.validDelete() || req.Method != http.MethodDelete || req.URL.Scheme != "https" || req.URL.Host != "compute.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/compute/v1/projects/"+t.target.Project+"/global/firewalls/"+t.target.Name || req.URL.RawQuery != "requestId="+t.target.RequestID || (req.Host != "" && req.Host != req.URL.Host) || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" || req.Header.Get("Range") != "" || req.Header.Get("X-HTTP-Method-Override") != "" || req.Context().Err() != nil || t.used.Swap(true) {
		return nil, errTeardown
	}
	res, dispatchErr := t.base.RoundTrip(req)
	if res == nil || res.Body == nil {
		return nil, errTeardown
	}
	raw, readErr := io.ReadAll(io.LimitReader(res.Body, teardownDeleteResponseLimit+1))
	closeErr := res.Body.Close()
	if res.StatusCode == http.StatusOK && readErr == nil && len(raw) <= teardownDeleteResponseLimit {
		normalized, err := googleTeardownDeleteOperationJSON(raw)
		if err == nil {
			t.raw = normalized
		}
	}
	if dispatchErr != nil || readErr != nil || closeErr != nil || req.Context().Err() != nil || len(t.raw) == 0 {
		return nil, errTeardown
	}
	t.observed = true
	res.Body = io.NopCloser(bytes.NewReader(raw))
	return res, nil
}
