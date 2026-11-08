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
	"strings"
	"sync/atomic"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	"github.com/thelostorbital/ctrldb/internal/runner"
	monitoring "google.golang.org/api/monitoring/v3"
	"google.golang.org/api/option"
)

func (c *ReadClient) readTeardownMetricDescriptor(ctx context.Context, runtime sdkRuntime, target teardownTarget) (teardownObservation, error) {
	if c == nil || c.googleIdentity == nil || ctx == nil || ctx.Err() != nil || !runtime.matches(c.boundary) || !validGoogleTeardownMetricDescriptorTarget(target) || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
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
	return c.googleIdentity.teardownMetricDescriptor(bounded, target)
}

func (r *googleIdentityReader) teardownMetricDescriptor(ctx context.Context, target teardownTarget) (teardownObservation, error) {
	if ctx == nil || ctx.Err() != nil || !validGoogleTeardownMetricDescriptorTarget(target) {
		return teardownObservation{}, errTeardown
	}
	identity := googleIdentityTarget{Account: target.Account, Project: target.Project}
	creds, err := r.identityCredentials(ctx, identity)
	if err != nil {
		return teardownObservation{}, errTeardown
	}
	defer r.closeIdle()
	observed, err := r.readWithCredentials(ctx, identity, creds)
	if err != nil || (strings.Split(target.Name, "/")[1] != observed.Project && strings.Split(target.Name, "/")[1] != observed.ProjectNumber) {
		return teardownObservation{}, errTeardown
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleTeardownMetricDescriptorHTTP{base: r.base, target: target}
	hc, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{target.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return teardownObservation{}, errTeardown
	}
	hc.Timeout = 20 * time.Second
	hc.CheckRedirect = noGoogleIdentityRedirect
	hc.Transport = googleReadContextHTTP{ctx: ctx, base: hc.Transport}
	api, err := monitoring.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://monitoring.googleapis.com/"), option.WithLogger(logger))
	if err != nil {
		return teardownObservation{}, errTeardown
	}
	// The official client dispatches the recorded full metric-descriptor lookup.
	// Preserve the full bounded response before typed decoding drops future fields.
	_, _ = api.Projects.MetricDescriptors.Get(target.Name).Context(ctx).Do()
	if ctx.Err() != nil || !transport.observed {
		return teardownObservation{}, errTeardown
	}
	return teardownObservation{Exists: !transport.absent, Resource: bytes.Clone(transport.raw)}, nil
}

type googleTeardownMetricDescriptorHTTP struct {
	base             http.RoundTripper
	target           teardownTarget
	used             atomic.Bool
	observed, absent bool
	raw              []byte
}

func (t *googleTeardownMetricDescriptorHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || !validGoogleTeardownMetricDescriptorTarget(t.target) || req.Method != http.MethodGet || req.URL.Scheme != "https" || req.URL.Host != "monitoring.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/v3/"+t.target.Name || req.URL.RawQuery != "alt=json&prettyPrint=false" || (req.Host != "" && req.Host != req.URL.Host) || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" || req.Header.Get("Range") != "" || req.Header.Get("X-HTTP-Method-Override") != "" || req.Context().Err() != nil || t.used.Swap(true) {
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
		t.raw, err = googleTeardownMetricDescriptorJSON(raw)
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

// A recorded name may contain the verified project ID or numeric project ID.
// The fresh identity observation above binds numeric aliases before dispatch.
func validGoogleTeardownMetricDescriptorTarget(t teardownTarget) bool {
	parts := strings.SplitN(t.Name, "/", 4)
	return t.Kind == "metric-descriptor" && t.validRead() && len(parts) == 4 && parts[0] == "projects" && (parts[1] == t.Project || iamUniqueIDPattern.MatchString(parts[1])) && parts[2] == "metricDescriptors" && validTeardownMetricDescriptorID(parts[3])
}

func validTeardownMetricDescriptorID(id string) bool {
	if len(id) == 0 || len(id) > 1024 || strings.HasPrefix(id, "/") || strings.HasSuffix(id, "/") {
		return false
	}
	for _, segment := range strings.Split(id, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
	}
	for _, ch := range id {
		if ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '_' || ch == '.' || ch == '~' || ch == '/' {
			continue
		}
		return false
	}
	return true
}
