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

func (c *ReadClient) readTeardownObjects(ctx context.Context, runtime sdkRuntime, target teardownTarget) (teardownObservation, error) {
	if c == nil || c.googleIdentity == nil || ctx == nil || ctx.Err() != nil || !runtime.matches(c.boundary) || !validGoogleTeardownObjectsTarget(target) || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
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
	return c.googleIdentity.teardownObjects(bounded, target)
}

const teardownObjectsFields = "items(name,generation,size),nextPageToken"

func (r *googleIdentityReader) teardownObjects(ctx context.Context, target teardownTarget) (teardownObservation, error) {
	if ctx == nil || ctx.Err() != nil || !validGoogleTeardownObjectsTarget(target) {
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
	rows := make([]json.RawMessage, 0)
	seen := map[string]bool{}
	token := ""
	total := len("{\"exists\": true, \"resource\": {\"objects\": []}}\n")
	for range 200 {
		page, err := r.teardownObjectsPage(ctx, creds, target, token)
		if err != nil {
			return teardownObservation{}, errTeardown
		}
		if page.absent {
			return teardownObservation{Resource: json.RawMessage("null")}, nil
		}
		for _, row := range page.rows {
			total += teardownObjectsLegacySize(row)
			if len(rows) > 0 {
				total += 2
			}
			if total > int(readStdoutLimit) {
				return teardownObservation{}, errTeardown
			}
			rows = append(rows, row)
		}
		if page.next == "" {
			raw := []byte(`{"objects":[`)
			for i, row := range rows {
				if i > 0 {
					raw = append(raw, ',')
				}
				raw = append(raw, row...)
			}
			raw = append(raw, ']', '}')
			if ctx.Err() != nil {
				return teardownObservation{}, errTeardown
			}
			return teardownObservation{Exists: true, Resource: raw}, nil
		}
		if seen[page.next] {
			return teardownObservation{}, errTeardown
		}
		seen[page.next] = true
		token = page.next
	}
	return teardownObservation{}, errTeardown
}

// Each page is one independently guarded request. An uncertain page is never
// retried, and no partial inventory escapes to the deletion state machine.
func (r *googleIdentityReader) teardownObjectsPage(ctx context.Context, creds *auth.Credentials, target teardownTarget, token string) (*googleTeardownObjectsHTTP, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleTeardownObjectsHTTP{base: r.base, target: target, token: token}
	hc, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{target.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return nil, errTeardown
	}
	hc.Timeout = 20 * time.Second
	hc.CheckRedirect = noGoogleIdentityRedirect
	hc.Transport = googleReadContextHTTP{ctx: ctx, base: hc.Transport}
	api, err := storage.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://storage.googleapis.com/storage/v1/"), option.WithLogger(logger))
	if err != nil {
		return nil, errTeardown
	}
	call := api.Objects.List(target.Name).Versions(true).MaxResults(1000).Fields(googleapi.Field(teardownObjectsFields)).Context(ctx)
	if token != "" {
		call.PageToken(token)
	}
	_, _ = call.Do()
	if ctx.Err() != nil || !transport.observed {
		return nil, errTeardown
	}
	return transport, nil
}

type googleTeardownObjectsHTTP struct {
	base             http.RoundTripper
	target           teardownTarget
	token            string
	used             atomic.Bool
	observed, absent bool
	rows             []json.RawMessage
	next             string
}

func (t *googleTeardownObjectsHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || !validGoogleTeardownObjectsTarget(t.target) || req.Method != http.MethodGet || req.URL.Scheme != "https" || req.URL.Host != "storage.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/storage/v1/b/"+t.target.Name+"/o" || !validTeardownObjectsQuery(req.URL.RawQuery, t.token) || (req.Host != "" && req.Host != req.URL.Host) || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" || req.Header.Get("Range") != "" || req.Header.Get("X-HTTP-Method-Override") != "" || req.Context().Err() != nil || t.used.Swap(true) {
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
	case http.StatusOK:
		t.rows, t.next, err = googleTeardownObjectsPageJSON(raw)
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

func validGoogleTeardownObjectsTarget(t teardownTarget) bool {
	return t.Kind == "objects" && t.validRead() && storageBucketNamePattern.MatchString(t.Name)
}

func validTeardownObjectsQuery(raw, token string) bool {
	q, err := url.ParseQuery(raw)
	expected := map[string]string{"alt": "json", "prettyPrint": "false", "fields": teardownObjectsFields, "versions": "true", "maxResults": "1000"}
	if token != "" {
		expected["pageToken"] = token
	}
	if err != nil || len(q) != len(expected) {
		return false
	}
	for key, value := range expected {
		if len(q[key]) != 1 || q.Get(key) != value {
			return false
		}
	}
	return true
}
