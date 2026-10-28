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
	iam "google.golang.org/api/iam/v1"
	"google.golang.org/api/option"
)

const googleIAMRoleProjection = "name,title,description,includedPermissions,stage,etag,deleted"

type googleIAMRoleTarget struct {
	Identity googleIdentityTarget
	RoleID   string
}

func (t googleIAMRoleTarget) name() string { return IAMCustomRoleName(t.Identity.Project, t.RoleID) }
func (t googleIAMRoleTarget) valid() bool {
	return accountPattern.MatchString(t.Identity.Account) && runProjectPattern.MatchString(t.Identity.Project) && iamRoleIDPattern.MatchString(t.RoleID)
}

var errGoogleIAMRole = errors.New("google IAM role observation unavailable")

// IAM mutation verification must observe deleted, disabled and old revisions.
// Keep its parser and 8 MiB limit separate from inherited authorization reads.
func (client *IAMClient) readRoleDocument(ctx context.Context, common commandContext, roleID string) ([]byte, error) {
	if client.googleIdentity == nil {
		return client.run(ctx, iamRoleDescribeArguments(common, roleID), true)
	}
	target := googleIAMRoleTarget{Identity: googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}, RoleID: roleID}
	if ctx == nil || ctx.Err() != nil || !target.valid() || client.commandTimeout <= 0 || client.commandTimeout > iamMaxCommandTimeout {
		return nil, iamError(IAMFailureInvalid, iamSchemaRoleDescribe)
	}
	bounded, cancel := context.WithTimeout(ctx, client.commandTimeout)
	defer cancel()
	raw, err := client.googleIdentity.iamRoleDocument(bounded, target)
	if err != nil || bounded.Err() != nil {
		return nil, iamError(IAMFailureProcess, iamSchemaRoleDescribe)
	}
	return raw, nil
}

func (r *googleIdentityReader) iamRoleDocument(ctx context.Context, target googleIAMRoleTarget) ([]byte, error) {
	if !target.valid() {
		return nil, errGoogleIAMRole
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
	transport := &googleIAMRoleHTTP{base: r.base, target: target}
	client, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{target.Identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, errGoogleIAMRole
	}
	client.Timeout = 30 * time.Second
	client.CheckRedirect = noGoogleIdentityRedirect
	api, err := iam.NewService(ctx, option.WithHTTPClient(client), option.WithEndpoint("https://iam.googleapis.com/"), option.WithLogger(logger))
	if err != nil {
		return nil, errGoogleIAMRole
	}
	// One generated GET, no retries or cache. Preserve bytes for iamParseRole.
	role, err := api.Projects.Roles.Get(target.name()).Fields(googleIAMRoleProjection).Context(ctx).Do()
	if err != nil || role == nil || ctx.Err() != nil || len(transport.raw) == 0 {
		return nil, errGoogleIAMRole
	}
	return transport.raw, nil
}

type googleIAMRoleHTTP struct {
	base   http.RoundTripper
	target googleIAMRoleTarget
	raw    []byte
}

func (t *googleIAMRoleHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google IAM role transport rejected")
	if req == nil || req.URL == nil || !t.target.valid() || req.URL.Scheme != "https" || req.URL.Host != "iam.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/v1/"+t.target.name() || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || req.Header.Get("If-None-Match") != "" {
		return nil, invalid
	}
	q := req.URL.Query()
	if q.Get("alt") != "json" || q.Get("prettyPrint") != "false" || q.Get("fields") != googleIAMRoleProjection || len(q) != 3 || len(q["fields"]) != 1 || len(q["alt"]) != 1 || len(q["prettyPrint"]) != 1 {
		return nil, invalid
	}
	response, err := t.base.RoundTrip(req)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, invalid
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, iamStdoutLimit+1))
	_ = response.Body.Close()
	if err != nil || len(raw) > iamStdoutLimit || req.Context().Err() != nil {
		return nil, invalid
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		t.raw = raw
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
