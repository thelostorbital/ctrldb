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
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	resourcemanager "google.golang.org/api/cloudresourcemanager/v1"
	"google.golang.org/api/option"
)

const googleTrustedImagesConstraint = "constraints/compute.trustedImageProjects"

var errGoogleTrustedImages = errors.New("google trusted image policy read rejected")

type googleTrustedImagesTarget struct{ Identity googleIdentityTarget }

func (t googleTrustedImagesTarget) valid() bool {
	return accountPattern.MatchString(t.Identity.Account) && iamProjectIDPattern.MatchString(t.Identity.Project) && iamUniqueIDPattern.MatchString(t.Identity.ProjectNumber)
}
func (t googleTrustedImagesTarget) path() string {
	return "/v1/projects/" + t.Identity.Project + ":getEffectiveOrgPolicy"
}

func (c *ReadClient) readTrustedImagePolicy(ctx context.Context, common commandContext) ([]byte, error) {
	failure := &ReadError{kind: ReadFailureProcess, source: "trusted image policy"}
	target := googleTrustedImagesTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}}
	if c == nil || ctx == nil || ctx.Err() != nil || !target.valid() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, failure
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
	defer cancel()
	if c.googleIdentity == nil {
		return c.run(bounded, "trusted image policy", append(globalArguments(common, "resource-manager", "org-policies", "describe", "compute.trustedImageProjects"), "--effective", "--format=json"))
	}
	raw, err := c.googleIdentity.trustedImagesPolicy(bounded, target)
	if err != nil {
		return nil, failure
	}
	return raw, nil
}

func (r *googleIdentityReader) trustedImagesPolicy(ctx context.Context, target googleTrustedImagesTarget) ([]byte, error) {
	if !target.valid() {
		return nil, errGoogleTrustedImages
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
	transport := &googleTrustedImagesHTTP{base: r.base, target: target}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{target.Identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, errGoogleTrustedImages
	}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := resourcemanager.NewService(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://cloudresourcemanager.googleapis.com/"), option.WithLogger(logger))
	if err != nil {
		return nil, errGoogleTrustedImages
	}
	// This fixed read-only RPC uses POST. Generated Do dispatches once, with no
	// retry configuration. Preserve raw v1 JSON for the unchanged strict parser.
	_, err = client.Projects.GetEffectiveOrgPolicy("projects/"+target.Identity.Project, &resourcemanager.GetEffectiveOrgPolicyRequest{Constraint: googleTrustedImagesConstraint}).Context(ctx).Do()
	if err != nil || ctx.Err() != nil || !transport.success {
		return nil, errGoogleTrustedImages
	}
	return transport.raw, nil
}

type googleTrustedImagesHTTP struct {
	base    http.RoundTripper
	target  googleTrustedImagesTarget
	raw     []byte
	success bool
}

func (t *googleTrustedImagesHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google trusted image policy transport rejected")
	if req == nil || req.URL == nil || !t.target.valid() || req.URL.Scheme != "https" || req.URL.Host != "cloudresourcemanager.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != t.target.path() || req.Method != http.MethodPost || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || (req.Body == nil || req.Body == http.NoBody) || req.Header.Get("If-None-Match") != "" {
		return nil, invalid
	}
	q := req.URL.Query()
	if req.URL.RawQuery != "alt=json&prettyPrint=false" || q.Get("alt") != "json" || q.Get("prettyPrint") != "false" || len(q) != 2 || len(q["alt"]) != 1 || len(q["prettyPrint"]) != 1 {
		return nil, invalid
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, 1025))
	closeErr := req.Body.Close()
	var input struct {
		Constraint string `json:"constraint"`
	}
	if err != nil || closeErr != nil || len(body) > 1024 || decodeNetworkProviderJSON(body, &input) != nil || !backupAuditExactJSON(body, "constraint") || input.Constraint != googleTrustedImagesConstraint {
		return nil, invalid
	}
	projected := req.Clone(req.Context())
	projected.Body = io.NopCloser(bytes.NewReader(body))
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
