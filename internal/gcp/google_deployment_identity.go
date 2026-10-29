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
	"google.golang.org/api/googleapi"
	iam "google.golang.org/api/iam/v1"
	"google.golang.org/api/option"
)

const googleDeploymentIdentityProjection = "email,name,projectId,uniqueId,disabled,etag,displayName,description,oauth2ClientId"

type googleNumericIdentityKind uint8

const (
	googleNumericIdentityProvisioned googleNumericIdentityKind = iota
	googleNumericIdentityHostBackup
)

func (k googleNumericIdentityKind) fields() string {
	switch k {
	case googleNumericIdentityProvisioned:
		return googleDeploymentIdentityProjection
	case googleNumericIdentityHostBackup:
		return googleIAMAccountProjection
	default:
		return ""
	}
}

type googleDeploymentIdentityTarget struct {
	Identity googleIdentityTarget
	UniqueID string
}

func (t googleDeploymentIdentityTarget) name() string {
	return "projects/" + t.Identity.Project + "/serviceAccounts/" + t.UniqueID
}
func (t googleDeploymentIdentityTarget) valid() bool {
	return accountPattern.MatchString(t.Identity.Account) && runProjectPattern.MatchString(t.Identity.Project) && iamUniqueIDPattern.MatchString(t.UniqueID) && iamUniqueIDPattern.MatchString(t.Identity.ProjectNumber)
}

var errGoogleDeploymentIdentity = errors.New("google deployment identity observation unavailable")

// Each settling attempt uses a fresh observation of the original numeric account.
func (c *ReadClient) readDeploymentIdentityDocument(ctx context.Context, common commandContext, uniqueID string, until time.Time) ([]byte, error) {
	target := googleDeploymentIdentityTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, uniqueID}
	if ctx == nil || ctx.Err() != nil || !target.valid() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errIdentityInsert
	}
	return runSettlingRead(ctx, c, until, func(ctx context.Context) ([]byte, error) {
		bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
		defer cancel()
		if c.googleIdentity == nil {
			return c.run(bounded, "original deployment identity", globalArguments(common, "iam", "service-accounts", "describe", uniqueID, provisionedIdentityFields))
		}
		return c.googleIdentity.deploymentIdentityDocument(bounded, target)
	})
}

func (c *ReadClient) readHostBackupAccount(ctx context.Context, common commandContext, uniqueID string) ([]byte, error) {
	failure := &ReadError{kind: ReadFailureProcess, source: iamSchemaServiceAccountDescribe}
	target := googleDeploymentIdentityTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, uniqueID}
	if c == nil || ctx == nil || ctx.Err() != nil || !target.valid() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, failure
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
	defer cancel()
	if c.googleIdentity == nil {
		command := iamServiceAccountDescribeArguments(common, uniqueID)
		return c.run(bounded, command.schema, command.arguments)
	}
	raw, err := c.googleIdentity.numericIdentityDocument(bounded, target, googleNumericIdentityHostBackup)
	if err != nil {
		return nil, failure
	}
	return raw, nil
}

func (r *googleIdentityReader) deploymentIdentityDocument(ctx context.Context, target googleDeploymentIdentityTarget) ([]byte, error) {
	return r.numericIdentityDocument(ctx, target, googleNumericIdentityProvisioned)
}

func (r *googleIdentityReader) numericIdentityDocument(ctx context.Context, target googleDeploymentIdentityTarget, kind googleNumericIdentityKind) ([]byte, error) {
	if !target.valid() || kind.fields() == "" {
		return nil, errGoogleDeploymentIdentity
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
	transport := &googleDeploymentIdentityHTTP{base: r.base, target: target, kind: kind}
	client, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{target.Identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, errGoogleDeploymentIdentity
	}
	client.Timeout = 30 * time.Second
	client.CheckRedirect = noGoogleIdentityRedirect
	api, err := iam.NewService(ctx, option.WithHTTPClient(client), option.WithEndpoint("https://iam.googleapis.com/"), option.WithLogger(logger))
	if err != nil {
		return nil, errGoogleDeploymentIdentity
	}
	// One generated GET per observation; the caller owns settling. Keep raw
	// successful bytes for strict parsing, including malformed data.
	_, _ = api.Projects.ServiceAccounts.Get(target.name()).Fields(googleapi.Field(kind.fields())).Context(ctx).Do()
	if ctx.Err() != nil {
		return nil, errGoogleDeploymentIdentity
	}
	if transport.success {
		return transport.raw, nil
	}
	return nil, errGoogleDeploymentIdentity
}

type googleDeploymentIdentityHTTP struct {
	base    http.RoundTripper
	target  googleDeploymentIdentityTarget
	kind    googleNumericIdentityKind
	raw     []byte
	success bool
}

func (t *googleDeploymentIdentityHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google deployment identity transport rejected")
	if req == nil || req.URL == nil || !t.target.valid() || t.kind.fields() == "" || req.URL.Scheme != "https" || req.URL.Host != "iam.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/v1/"+t.target.name() || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" {
		return nil, invalid
	}
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || q.Get("alt") != "json" || q.Get("prettyPrint") != "false" || q.Get("fields") != t.kind.fields() || len(q) != 3 || len(q["fields"]) != 1 || len(q["alt"]) != 1 || len(q["prettyPrint"]) != 1 {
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
		t.success = true
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
