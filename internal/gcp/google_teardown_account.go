// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	"github.com/thelostorbital/ctrldb/internal/runner"
	iam "google.golang.org/api/iam/v1"
	"google.golang.org/api/option"
)

// errTeardownAccountListed is a refused by-ID account read whose account is
// still in the project list.
var errTeardownAccountListed = errors.New("teardown account read refused while the account is still listed")

func (c *ReadClient) readTeardownAccount(ctx context.Context, target teardownTarget) (teardownObservation, error) {
	if c == nil || c.googleIdentity == nil || ctx == nil || ctx.Err() != nil || target.Kind != "service-account" || !target.validRead() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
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
	return c.googleIdentity.teardownAccount(bounded, target)
}

func (r *googleIdentityReader) teardownAccount(ctx context.Context, target teardownTarget) (teardownObservation, error) {
	if ctx == nil || ctx.Err() != nil || target.Kind != "service-account" || !target.validRead() {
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
	transport := &googleTeardownAccountHTTP{base: r.base, target: target}
	hc, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{target.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return teardownObservation{}, errTeardown
	}
	hc.Timeout = 20 * time.Second
	hc.CheckRedirect = noGoogleIdentityRedirect
	hc.Transport = googleReadContextHTTP{ctx: ctx, base: hc.Transport}
	api, err := iam.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://iam.googleapis.com/"), option.WithLogger(logger))
	if err != nil {
		return teardownObservation{}, errTeardown
	}
	// The official client dispatches the original wildcard numeric lookup.
	// Preserve the full bounded response before typed decoding drops future fields.
	_, _ = api.Projects.ServiceAccounts.Get("projects/-/serviceAccounts/" + target.Name).Context(ctx).Do()
	if ctx.Err() != nil {
		return teardownObservation{}, errTeardown
	}
	if transport.forbidden {
		return r.teardownAccountListed(ctx, identity, target)
	}
	if !transport.observed {
		return teardownObservation{}, errTeardown
	}
	return teardownObservation{Exists: !transport.absent, Resource: bytes.Clone(transport.raw)}, nil
}

// IAM answers a read of a deleted (or never created) account with 403
// IAM_PERMISSION_DENIED, not 404 (live attempt 103, after its deletion). A
// 403 alone proves nothing, so absence is proven independently: the account's
// unique ID is missing from a complete list of the project's accounts. A
// still-listed account is errTeardownAccountListed: a refusal everywhere
// except the post-deletion absence wait, because the list lags a deletion
// by seconds (live probe 9 Dec: listed 3 s after deletion, gone by 11 s).
func (r *googleIdentityReader) teardownAccountListed(ctx context.Context, identity googleIdentityTarget, target teardownTarget) (teardownObservation, error) {
	raw, err := r.serviceAccounts(ctx, identity)
	var rows []serviceAccountWire
	if err != nil || ctx.Err() != nil || json.Unmarshal(raw, &rows) != nil || rows == nil {
		return teardownObservation{}, errTeardown
	}
	for _, row := range rows {
		if row.UniqueID == target.Name {
			return teardownObservation{}, errTeardownAccountListed
		}
	}
	return teardownObservation{Exists: false, Resource: json.RawMessage("null")}, nil
}

type googleTeardownAccountHTTP struct {
	base                        http.RoundTripper
	target                      teardownTarget
	used                        atomic.Bool
	observed, absent, forbidden bool
	raw                         []byte
}

func (t *googleTeardownAccountHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || t.target.Kind != "service-account" || !t.target.validRead() || req.Method != http.MethodGet || req.URL.Scheme != "https" || req.URL.Host != "iam.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/v1/projects/-/serviceAccounts/"+t.target.Name || req.URL.RawQuery != "alt=json&prettyPrint=false" || (req.Host != "" && req.Host != req.URL.Host) || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" || req.Header.Get("Range") != "" || req.Header.Get("X-HTTP-Method-Override") != "" || req.Context().Err() != nil || t.used.Swap(true) {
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
		t.raw, err = googleTeardownAccountJSON(raw)
		if err != nil {
			return nil, errTeardown
		}
	case http.StatusForbidden:
		// Not an observation: the caller proves absence from the account list.
		t.forbidden = true
		res.Body = io.NopCloser(bytes.NewReader(raw))
		return res, nil
	default:
		return nil, errTeardown
	}
	t.observed = true
	res.Body = io.NopCloser(bytes.NewReader(raw))
	return res, nil
}

// Preserve optional false/empty values and future fields without reserializing
// the generated response. Only the original identity pair authorizes deletion.
func googleTeardownAccountJSON(raw []byte) ([]byte, error) {
	var fields map[string]json.RawMessage
	if decodeVersionJSON(raw, &fields) != nil || fields == nil {
		return nil, errTeardown
	}
	for _, key := range []string{"name", "projectId", "uniqueId", "email", "displayName", "etag", "description", "oauth2ClientId", "disabled"} {
		if bytes.Equal(bytes.TrimSpace(fields[key]), []byte("null")) {
			delete(fields, key)
		}
	}
	if value, ok := fields["etag"]; ok {
		var text string
		if json.Unmarshal(value, &text) != nil {
			return nil, errTeardown
		}
		decoded, err := base64.URLEncoding.DecodeString(text)
		if err != nil {
			decoded, err = base64.StdEncoding.DecodeString(text)
		}
		if err != nil {
			return nil, errTeardown
		}
		fields["etag"] = json.RawMessage(strconv.Quote(base64.URLEncoding.EncodeToString(decoded)))
	}
	normalized, err := json.Marshal(fields)
	var account iam.ServiceAccount
	if err != nil || int64(len(normalized)) > readStdoutLimit || json.Unmarshal(normalized, &account) != nil {
		return nil, errTeardown
	}
	return normalized, nil
}
