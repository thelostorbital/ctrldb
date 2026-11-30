// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	oslogin "cloud.google.com/go/oslogin/apiv1"
	"cloud.google.com/go/oslogin/apiv1/osloginpb"
	"github.com/googleapis/gax-go/v2"
	"github.com/thelostorbital/ctrldb/internal/runner"
	"google.golang.org/api/option"
)

func googleOSLoginProfileFailure() error {
	return &ReadError{kind: ReadFailureIdentity, source: "OS Login profile is missing, ambiguous or changed"}
}
func (c *ReadClient) readOSLoginProfile(ctx context.Context, common commandContext) ([]byte, error) {
	if c == nil || ctx == nil || ctx.Err() != nil || !iamHumanAccountPattern.MatchString(common.account) || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, googleOSLoginProfileFailure()
	}
	if c.googleIdentity == nil {
		return c.run(ctx, "OS Login POSIX profile", globalArguments(common, "compute", "os-login", "describe-profile", "--format=json(name,posixAccounts)"))
	}
	target := googleIdentityTarget{common.account, common.project, common.projectNumber}
	result, err := c.reusedReadFor(ctx, "google-oslogin-profile", target, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.osloginProfile(bounded, target)
		return runner.Result{Stdout: raw}, err
	})
	return result.Stdout, err
}
func (r *googleIdentityReader) osloginProfile(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !iamHumanAccountPattern.MatchString(target.Account) {
		return nil, googleOSLoginProfileFailure()
	}
	creds, err := r.identityCredentials(ctx, target)
	if err != nil {
		return nil, googleOSLoginProfileFailure()
	}
	defer r.closeIdle()
	if _, err = r.readWithCredentials(ctx, target, creds); err != nil {
		return nil, googleOSLoginProfileFailure()
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleOSLoginProfileHTTP{base: r.base, target: target}
	hc, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{target.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return nil, googleOSLoginProfileFailure()
	}
	hc.Timeout = 30 * time.Second
	hc.CheckRedirect = noGoogleIdentityRedirect
	api, err := oslogin.NewRESTClient(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://oslogin.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, googleOSLoginProfileFailure()
	}
	defer func() { _ = api.Close() }()
	// Match describe-profile: no projectId/systemId, provision or SSH key API.
	// Project binds the independently authenticated credential/quota context.
	profile, err := api.GetLoginProfile(ctx, &osloginpb.GetLoginProfileRequest{Name: "users/" + target.Account}, gax.WithTimeout(30*time.Second), gax.WithRetry(func() gax.Retryer { return nil }))
	if err != nil || profile == nil || ctx.Err() != nil || len(transport.raw) == 0 {
		return nil, googleOSLoginProfileFailure()
	}
	return bytes.Clone(transport.raw), nil
}

type googleOSLoginProfileHTTP struct {
	base   http.RoundTripper
	target googleIdentityTarget
	used   atomic.Bool
	raw    []byte
}

func (t *googleOSLoginProfileHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	fail := googleOSLoginProfileFailure
	if req == nil || req.URL == nil || !iamHumanAccountPattern.MatchString(t.target.Account) || !iamProjectIDPattern.MatchString(t.target.Project) || req.Method != http.MethodGet || req.URL.Scheme != "https" || req.URL.Host != "oslogin.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/v1/users/"+url.PathEscape(t.target.Account)+"/loginProfile" || (req.Host != "" && req.Host != req.URL.Host) || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" || req.Header.Get("Range") != "" || req.Header.Get("X-HTTP-Method-Override") != "" || req.Header.Get("X-Goog-User-Project") != t.target.Project || req.Context().Err() != nil {
		return nil, fail()
	}
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || len(q) != 1 || len(q["$alt"]) != 1 || q.Get("$alt") != "json;enum-encoding=int" || t.used.Swap(true) {
		return nil, fail()
	}
	projected := req.Clone(req.Context())
	q.Set("fields", "name,posixAccounts")
	projected.URL.RawQuery = q.Encode()
	res, err := t.base.RoundTrip(projected)
	if err != nil || res == nil || res.Body == nil {
		if res != nil && res.Body != nil {
			_ = res.Body.Close()
		}
		return nil, fail()
	}
	raw, readErr := io.ReadAll(io.LimitReader(res.Body, readStdoutLimit+1))
	closeErr := res.Body.Close()
	if readErr != nil || closeErr != nil || int64(len(raw)) > readStdoutLimit || req.Context().Err() != nil || res.StatusCode != http.StatusOK || !utf8.Valid(raw) || !teardownObjectsValidSurrogates(raw) {
		return nil, fail()
	}
	normalized, err := googleOSLoginProfileJSON(raw)
	if err != nil {
		return nil, fail()
	}
	t.raw = normalized
	res.Body = io.NopCloser(bytes.NewReader(normalized))
	return res, nil
}
