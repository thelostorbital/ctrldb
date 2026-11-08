// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"sync/atomic"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	transfer "cloud.google.com/go/storagetransfer/apiv1"
	"cloud.google.com/go/storagetransfer/apiv1/storagetransferpb"
	"github.com/googleapis/gax-go/v2"
	"github.com/thelostorbital/ctrldb/internal/runner"
	"google.golang.org/api/option"
)

func (c *ReadClient) readTeardownTransferJob(ctx context.Context, runtime sdkRuntime, target teardownTarget) (teardownObservation, error) {
	if c == nil || c.googleIdentity == nil || ctx == nil || ctx.Err() != nil || !runtime.matches(c.boundary) || !validGoogleTeardownTransferJobTarget(target) || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return teardownObservation{}, errTeardown
	}
	request := runner.Request{Executable: c.executable, Environment: append([]runner.EnvironmentVariable(nil), c.environment...), Timeout: c.commandTimeout, StdoutLimitBytes: readStdoutLimit, StderrLimitBytes: readStderrLimit}
	environment, err := runner.EnvironmentStrings(request)
	if runner.ValidateRequest(request) != nil || err != nil || request.Executable != c.boundary.configuredExecutable || !equalStrings(environment, c.boundary.environment) {
		return teardownObservation{}, errTeardown
	}
	// The legacy SDK request had a 20-second cap. Teardown observations are
	// always fresh, including consecutive absence and post-delete checks.
	bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
	defer cancel()
	return c.googleIdentity.teardownTransferJob(bounded, target)
}

func (r *googleIdentityReader) teardownTransferJob(ctx context.Context, target teardownTarget) (teardownObservation, error) {
	if ctx == nil || ctx.Err() != nil || !validGoogleTeardownTransferJobTarget(target) {
		return teardownObservation{}, errTeardown
	}
	identity := googleIdentityTarget{Account: target.Account, Project: target.Project}
	creds, err := r.identityCredentials(ctx, identity)
	if err != nil {
		return teardownObservation{}, errTeardown
	}
	defer r.closeIdle()
	if _, err = r.readWithCredentials(ctx, identity, creds); err != nil {
		return teardownObservation{}, errTeardown
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleTeardownTransferJobHTTP{base: r.base, target: target}
	hc, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{target.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return teardownObservation{}, errTeardown
	}
	hc.Timeout = 20 * time.Second
	hc.CheckRedirect = noGoogleIdentityRedirect
	hc.Transport = googleReadContextHTTP{ctx: ctx, base: hc.Transport}
	api, err := transfer.NewRESTClient(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://storagetransfer.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return teardownObservation{}, errTeardown
	}
	defer func() { _ = api.Close() }()
	// The official client dispatches the recorded full job lookup.
	// Preserve the full bounded response before typed decoding drops future fields.
	_, _ = api.GetTransferJob(ctx, &storagetransferpb.GetTransferJobRequest{JobName: target.Name, ProjectId: target.Project}, gax.WithTimeout(20*time.Second), gax.WithRetry(func() gax.Retryer { return nil }))
	if ctx.Err() != nil || !transport.observed {
		return teardownObservation{}, errTeardown
	}
	return teardownObservation{Exists: !transport.absent, Resource: bytes.Clone(transport.raw)}, nil
}

type googleTeardownTransferJobHTTP struct {
	base             http.RoundTripper
	target           teardownTarget
	used             atomic.Bool
	observed, absent bool
	raw              []byte
}

func (t *googleTeardownTransferJobHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || !validGoogleTeardownTransferJobTarget(t.target) || req.Method != http.MethodGet || req.URL.Scheme != "https" || req.URL.Host != "storagetransfer.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/v1/"+t.target.Name || !validTeardownTransferQuery(req.URL.RawQuery, t.target.Project) || (req.Host != "" && req.Host != req.URL.Host) || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" || req.Header.Get("Range") != "" || req.Header.Get("X-HTTP-Method-Override") != "" || req.Context().Err() != nil || t.used.Swap(true) {
		return nil, errTeardown
	}
	// Keep the legacy named-enum response, rather than the REST client's
	// numeric-enum default. The endpoint, project and resource stay bound.
	forwarded := req.Clone(req.Context())
	q := forwarded.URL.Query()
	q.Del("$alt")
	q.Set("alt", "json")
	forwarded.URL.RawQuery = q.Encode()
	res, err := t.base.RoundTrip(forwarded)
	if err != nil || res == nil || res.Body == nil {
		if res != nil && res.Body != nil {
			_ = res.Body.Close()
		}
		return nil, errTeardown
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, readStdoutLimit+1))
	closeErr := res.Body.Close()
	if err != nil || closeErr != nil || int64(len(raw)) > readStdoutLimit || req.Context().Err() != nil {
		return nil, errTeardown
	}
	switch res.StatusCode {
	case http.StatusNotFound:
		t.absent = true
		t.raw = json.RawMessage("null")
	case http.StatusOK:
		t.raw, err = googleTeardownTransferJobJSON(raw)
		if err != nil {
			return nil, errTeardown
		}
	default:
		return nil, errTeardown
	}
	t.observed = true
	res.Body = io.NopCloser(bytes.NewReader(raw))
	return res, nil
}

var googleTeardownTransferName = regexp.MustCompile(`^transferJobs/[A-Za-z0-9._~-]*[A-Za-z0-9]$`)

func validGoogleTeardownTransferJobTarget(t teardownTarget) bool {
	return t.Kind == "transfer-job" && t.validRead() && len(t.Name) <= 128 && googleTeardownTransferName.MatchString(t.Name)
}

func validTeardownTransferQuery(raw, project string) bool {
	q, err := url.ParseQuery(raw)
	return err == nil && len(q) == 2 && len(q["$alt"]) == 1 && q.Get("$alt") == "json;enum-encoding=int" && len(q["projectId"]) == 1 && q.Get("projectId") == project
}
