// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	compute "cloud.google.com/go/compute/apiv1"
	"cloud.google.com/go/compute/apiv1/computepb"
	"github.com/googleapis/gax-go/v2"
	"google.golang.org/api/option"
)

const googleProjectBootFields = "id,name,commonInstanceMetadata(fingerprint,items(key))"

var errGoogleProjectBoot = errors.New("google project boot metadata read rejected")

type googleProjectBootTarget struct{ Identity googleIdentityTarget }

func (t googleProjectBootTarget) valid() bool {
	return accountPattern.MatchString(t.Identity.Account) && iamProjectIDPattern.MatchString(t.Identity.Project) && iamUniqueIDPattern.MatchString(t.Identity.ProjectNumber)
}
func (t googleProjectBootTarget) path() string { return "/compute/v1/projects/" + t.Identity.Project }

func (c *ReadClient) readProjectBootMetadata(ctx context.Context, common commandContext) ([]byte, error) {
	failure := &ReadError{kind: ReadFailureProcess, source: "project boot metadata keys"}
	target := googleProjectBootTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}}
	if c == nil || ctx == nil || ctx.Err() != nil || !target.valid() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, failure
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
	defer cancel()
	if c.googleIdentity == nil {
		return c.run(bounded, "project boot metadata keys", append(globalArguments(common, "compute", "project-info", "describe"), projectBootProjection))
	}
	raw, err := c.googleIdentity.projectBootMetadata(bounded, target)
	if err != nil {
		return nil, failure
	}
	return raw, nil
}

func (r *googleIdentityReader) projectBootMetadata(ctx context.Context, target googleProjectBootTarget) ([]byte, error) {
	if !target.valid() {
		return nil, errGoogleProjectBoot
	}
	creds, err := r.identityCredentials(ctx, target.Identity)
	if err != nil {
		return nil, err
	}
	defer r.closeIdle()
	if _, err := r.readWithCredentials(ctx, target.Identity, creds); err != nil {
		return nil, err
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleProjectBootHTTP{base: r.base, target: target}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{target.Identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, errGoogleProjectBoot
	}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := compute.NewProjectsRESTClient(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, errGoogleProjectBoot
	}
	defer func() { _ = client.Close() }()
	// Request only metadata keys and fingerprint, never metadata values.
	// Keep the raw projection so protobuf
	// decoding cannot discard unknown fields or normalize ambiguous evidence.
	// The unchanged domain parser validates it before any proof can be returned.
	_, _ = client.Get(ctx, &computepb.GetProjectRequest{Project: target.Identity.Project}, gax.WithRetry(func() gax.Retryer { return nil }))
	if ctx.Err() != nil || !transport.success {
		return nil, errGoogleProjectBoot
	}
	return transport.raw, nil
}

type googleProjectBootHTTP struct {
	base    http.RoundTripper
	target  googleProjectBootTarget
	raw     []byte
	success bool
}

func (t *googleProjectBootHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google project boot metadata transport rejected")
	if req == nil || req.URL == nil || !t.target.valid() || req.URL.Scheme != "https" || req.URL.Host != "compute.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != t.target.path() || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" || req.URL.RawQuery != "" {
		return nil, invalid
	}
	projected := req.Clone(req.Context())
	projected.URL.RawQuery = url.Values{"fields": []string{googleProjectBootFields}}.Encode()
	response, err := t.base.RoundTrip(projected)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, invalid
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, readStdoutLimit+1))
	_ = response.Body.Close()
	if err != nil || int64(len(raw)) > readStdoutLimit || req.Context().Err() != nil {
		return nil, invalid
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		t.raw, t.success = raw, true
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
