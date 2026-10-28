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
	"strings"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	iam "google.golang.org/api/iam/v2"
	"google.golang.org/api/option"
)

func (c *ReadClient) verifyBackupDenyPolicyAbsent(ctx context.Context, common commandContext, id string) error {
	if !backupPolicyID.MatchString(id) {
		return errDeploymentBackupStorage
	}
	raw, err := c.readDenyPolicyList(ctx, common)
	if err != nil || backupDenyPolicyAbsent(raw, common.projectNumber, id) != nil {
		return errDeploymentBackupStorage
	}
	return nil
}

func (c *ReadClient) readDenyPolicyList(ctx context.Context, common commandContext) ([]byte, error) {
	target := googleIdentityTarget{common.account, common.project, common.projectNumber}
	if ctx == nil || ctx.Err() != nil || !iamUniqueIDPattern.MatchString(target.ProjectNumber) || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errDeploymentBackupStorage
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
	defer cancel()
	if c.googleIdentity == nil {
		return c.run(bounded, "backup deny policy absence", globalArguments(common, "iam", "policies", "list", "--attachment-point=cloudresourcemanager.googleapis.com/projects/"+common.projectNumber, "--kind=denypolicies", "--format=json"))
	}
	return c.googleIdentity.denyPolicyList(bounded, target)
}

func denyPolicyListParent(number string) string {
	return "policies/cloudresourcemanager.googleapis.com%2Fprojects%2F" + number + "/denypolicies"
}

func (r *googleIdentityReader) denyPolicyList(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
	if !iamUniqueIDPattern.MatchString(target.ProjectNumber) {
		return nil, errBackupDeny
	}
	creds, err := r.identityCredentials(ctx, target)
	if err != nil {
		return nil, err
	}
	defer r.closeIdle()
	if _, err = r.readWithCredentials(ctx, target, creds); err != nil {
		return nil, err
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleDenyListHTTP{base: r.base, target: target}
	client, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{target.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, errBackupDeny
	}
	client.Timeout = 30 * time.Second
	client.CheckRedirect = noGoogleIdentityRedirect
	api, err := iam.NewService(ctx, option.WithHTTPClient(client), option.WithEndpoint("https://iam.googleapis.com/"), option.WithLogger(logger))
	if err != nil {
		return nil, errBackupDeny
	}
	// The original command returns one envelope, including nextPageToken. The
	// domain refuses partial inventory; do not silently enable automatic paging.
	response, err := api.Policies.ListPolicies(denyPolicyListParent(target.ProjectNumber)).Context(ctx).Do()
	if err != nil || response == nil || ctx.Err() != nil || len(transport.raw) == 0 {
		return nil, errBackupDeny
	}
	// Preserve raw metadata, unknown fields and pagination for the strict domain
	// parser instead of allowing generated decoding to normalize evidence.
	return transport.raw, nil
}

type googleDenyListHTTP struct {
	base   http.RoundTripper
	target googleIdentityTarget
	raw    []byte
}

func (t *googleDenyListHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google deny policy list transport rejected")
	path := "/v2/" + strings.ReplaceAll(denyPolicyListParent(t.target.ProjectNumber), "%", "%25")
	if req == nil || req.URL == nil || !iamUniqueIDPattern.MatchString(t.target.ProjectNumber) || req.URL.Scheme != "https" || req.URL.Host != "iam.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != path || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" {
		return nil, invalid
	}
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || q.Get("alt") != "json" || q.Get("prettyPrint") != "false" || len(q) != 2 || len(q["alt"]) != 1 || len(q["prettyPrint"]) != 1 {
		return nil, invalid
	}
	response, err := t.base.RoundTrip(req)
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
		t.raw = raw
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
