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

const googleIAMAccountPolicyProjection = "bindings,etag,version"

var errGoogleIAMAccountPolicy = errors.New("google IAM account policy unavailable")

func (client *IAMClient) serviceAccountPolicyReader(common commandContext, email string) iamPolicyRead {
	return func(ctx context.Context) (iamPolicy, error) {
		return client.readServiceAccountPolicy(ctx, common, email)
	}
}

func (client *IAMClient) readServiceAccountPolicy(ctx context.Context, common commandContext, email string) (iamPolicy, error) {
	if client.googleIdentity == nil {
		return client.readPolicy(ctx, iamServiceAccountPolicyGetArguments(common, email))
	}
	target := googleIAMAccountTarget{Identity: googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}, Email: email}
	if ctx == nil || ctx.Err() != nil || !target.valid() || client.commandTimeout <= 0 || client.commandTimeout > iamMaxCommandTimeout {
		return iamPolicy{}, iamError(IAMFailureInvalid, iamSchemaServiceAccountPolicyGet)
	}
	bounded, cancel := context.WithTimeout(ctx, client.commandTimeout)
	defer cancel()
	raw, err := client.googleIdentity.iamAccountPolicyDocument(bounded, target)
	if err != nil || bounded.Err() != nil {
		return iamPolicy{}, iamError(IAMFailureProcess, iamSchemaServiceAccountPolicyGet)
	}
	policy, err := iamParseProviderPolicy(raw)
	if err != nil {
		return iamPolicy{}, iamError(IAMFailureSchema, iamSchemaServiceAccountPolicyGet)
	}
	return policy, nil
}

func (r *googleIdentityReader) iamAccountPolicyDocument(ctx context.Context, target googleIAMAccountTarget) ([]byte, error) {
	if !target.valid() {
		return nil, errGoogleIAMAccountPolicy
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
	transport := &googleIAMAccountPolicyHTTP{base: r.base, target: target}
	client, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{target.Identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, errGoogleIAMAccountPolicy
	}
	client.Timeout = 30 * time.Second
	client.CheckRedirect = noGoogleIdentityRedirect
	api, err := iam.NewService(ctx, option.WithHTTPClient(client), option.WithEndpoint("https://iam.googleapis.com/"), option.WithLogger(logger))
	if err != nil {
		return nil, errGoogleIAMAccountPolicy
	}
	// Read-only POST with an empty body and explicit version3. No cache or
	// retries; preserve raw fields for the existing policy parser and etag logic.
	account, err := api.Projects.ServiceAccounts.GetIamPolicy(target.name()).OptionsRequestedPolicyVersion(3).Fields(googleIAMAccountPolicyProjection).Context(ctx).Do()
	if err != nil || account == nil || ctx.Err() != nil || len(transport.raw) == 0 {
		return nil, errGoogleIAMAccountPolicy
	}
	return transport.raw, nil
}

type googleIAMAccountPolicyHTTP struct {
	base   http.RoundTripper
	target googleIAMAccountTarget
	raw    []byte
}

func (t *googleIAMAccountPolicyHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google IAM account policy transport rejected")
	if req == nil || req.URL == nil || !t.target.valid() || req.URL.Scheme != "https" || req.URL.Host != "iam.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/v1/"+t.target.name()+":getIamPolicy" || req.Method != http.MethodPost || (req.Body != nil && req.Body != http.NoBody) || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || req.Header.Get("If-None-Match") != "" {
		return nil, invalid
	}
	q := req.URL.Query()
	if q.Get("alt") != "json" || q.Get("prettyPrint") != "false" || q.Get("fields") != googleIAMAccountPolicyProjection || q.Get("options.requestedPolicyVersion") != "3" || len(q["options.requestedPolicyVersion"]) != 1 || len(q) != 4 || len(q["fields"]) != 1 || len(q["alt"]) != 1 || len(q["prettyPrint"]) != 1 {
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
