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
	"sync/atomic"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	"github.com/thelostorbital/ctrldb/internal/runner"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	storage "google.golang.org/api/storage/v1"
)

func (c *ReadClient) readTeardownBucket(ctx context.Context, runtime sdkRuntime, target teardownTarget) (teardownObservation, error) {
	if c == nil || c.googleIdentity == nil || ctx == nil || ctx.Err() != nil || !runtime.matches(c.boundary) || !validGoogleTeardownBucketTarget(target) || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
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
	return c.googleIdentity.teardownBucket(bounded, target)
}

func (r *googleIdentityReader) teardownBucket(ctx context.Context, target teardownTarget) (teardownObservation, error) {
	if ctx == nil || ctx.Err() != nil || !validGoogleTeardownBucketTarget(target) {
		return teardownObservation{}, errTeardown
	}
	identity := googleIdentityTarget{Account: target.Account, Project: target.Project}
	creds, err := r.identityCredentials(ctx, identity)
	if err != nil {
		return teardownObservation{}, errTeardown
	}
	defer r.closeIdle()
	_, err = r.readWithCredentials(ctx, identity, creds)
	if err != nil {
		return teardownObservation{}, errTeardown
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleTeardownBucketHTTP{base: r.base, target: target}
	hc, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{target.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return teardownObservation{}, errTeardown
	}
	hc.Timeout = 20 * time.Second
	hc.CheckRedirect = noGoogleIdentityRedirect
	hc.Transport = googleReadContextHTTP{ctx: ctx, base: hc.Transport}
	api, err := storage.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://storage.googleapis.com/storage/v1/"), option.WithLogger(logger))
	if err != nil {
		return teardownObservation{}, errTeardown
	}
	// The official client dispatches the current live bucket metadata lookup.
	// Keep the existing projection and bounded SDK representation, including optional
	// values and future fields. Never select a soft-deleted generation.
	_, _ = api.Buckets.Get(target.Name).Fields(googleapi.Field(teardownBucketFields)).Context(ctx).Do()
	if ctx.Err() != nil || !transport.observed {
		return teardownObservation{}, errTeardown
	}
	return teardownObservation{Exists: !transport.absent, Resource: bytes.Clone(transport.raw)}, nil
}

type googleTeardownBucketHTTP struct {
	base             http.RoundTripper
	target           teardownTarget
	used             atomic.Bool
	observed, absent bool
	raw              []byte
}

func (t *googleTeardownBucketHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || !validGoogleTeardownBucketTarget(t.target) || req.Method != http.MethodGet || req.URL.Scheme != "https" || req.URL.Host != "storage.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/storage/v1/b/"+t.target.Name || !validTeardownBucketQuery(req.URL.RawQuery) || (req.Host != "" && req.Host != req.URL.Host) || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" || req.Header.Get("Range") != "" || req.Header.Get("X-HTTP-Method-Override") != "" || req.Context().Err() != nil || t.used.Swap(true) {
		return nil, errTeardown
	}
	res, err := t.base.RoundTrip(req)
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
		t.raw, err = googleTeardownBucketJSON(raw)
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

const teardownBucketFields = "id,name,projectNumber,generation,metageneration,timeCreated,location,softDeletePolicy,versioning"

func validGoogleTeardownBucketTarget(t teardownTarget) bool {
	return t.Kind == "bucket" && t.validRead() && storageBucketNamePattern.MatchString(t.Name)
}

func validTeardownBucketQuery(raw string) bool {
	q, err := url.ParseQuery(raw)
	return err == nil && len(q) == 3 && len(q["alt"]) == 1 && q.Get("alt") == "json" && len(q["prettyPrint"]) == 1 && q.Get("prettyPrint") == "false" && len(q["fields"]) == 1 && q.Get("fields") == teardownBucketFields
}
