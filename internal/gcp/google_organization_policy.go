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
	"github.com/thelostorbital/ctrldb/internal/runner"
	resourcemanager "google.golang.org/api/cloudresourcemanager/v1"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
)

type googleOrganizationPolicyTarget struct {
	Identity     googleIdentityTarget
	Organization string
	View         projectPolicyView
}

func (c *ReadClient) readOrganizationPolicy(ctx context.Context, common commandContext, organization string, view projectPolicyView) ([]byte, error) {
	if !view.valid() || !iamUniqueIDPattern.MatchString(organization) {
		return nil, errIAMParse
	}
	if c.googleIdentity == nil {
		return c.run(ctx, "organization IAM policy", globalArguments(common, "organizations", "get-iam-policy", organization, "--format=json("+string(view)+")"))
	}
	if ctx == nil || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errIAMParse
	}
	target := googleOrganizationPolicyTarget{googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}, organization, view}
	result, err := c.reusedReadFor(ctx, "google-organization-policy", target, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.organizationPolicy(bounded, target)
		return runner.Result{Stdout: raw}, err
	})
	return result.Stdout, err
}

func (r *googleIdentityReader) organizationPolicy(ctx context.Context, target googleOrganizationPolicyTarget) ([]byte, error) {
	if !target.View.valid() || !iamUniqueIDPattern.MatchString(target.Organization) {
		return nil, errIAMParse
	}
	creds, err := r.identityCredentials(ctx, target.Identity)
	if err != nil {
		return nil, err
	}
	defer r.closeIdle()
	identity, err := r.readWithCredentials(ctx, target.Identity, creds)
	if err != nil {
		return nil, err
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleOrganizationPolicyHTTP{base: r.base, organization: target.Organization, view: target.View}
	client, err := httptransport.NewClient(&httptransport.Options{
		Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:     http.Header{"X-Goog-User-Project": []string{identity.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, errIAMParse
	}
	client.Timeout = 30 * time.Second
	client.CheckRedirect = noGoogleIdentityRedirect
	api, err := resourcemanager.NewService(ctx, option.WithHTTPClient(client), option.WithEndpoint("https://cloudresourcemanager.googleapis.com/"), option.WithLogger(logger))
	if err != nil {
		return nil, errIAMParse
	}
	// Match gcloud's supported version explicitly so conditional bindings cannot
	// disappear. Generated Do dispatches once. Keep raw projected bytes rather
	// than reconstructing default-valued policy fields from the generated type.
	policy, err := api.Organizations.GetIamPolicy("organizations/"+target.Organization, &resourcemanager.GetIamPolicyRequest{Options: &resourcemanager.GetPolicyOptions{RequestedPolicyVersion: 3}}).Fields(googleapi.Field(target.View)).Context(ctx).Do()
	if err != nil || policy == nil || ctx.Err() != nil || len(transport.raw) == 0 {
		return nil, errIAMParse
	}
	return transport.raw, nil
}

type googleOrganizationPolicyHTTP struct {
	base         http.RoundTripper
	organization string
	view         projectPolicyView
	raw          []byte
}

func (t *googleOrganizationPolicyHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("Google organization policy transport rejected")
	if req == nil || req.URL == nil || !t.view.valid() || !iamUniqueIDPattern.MatchString(t.organization) || req.URL.Scheme != "https" || req.URL.Host != "cloudresourcemanager.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/v1/organizations/"+t.organization+":getIamPolicy" || req.Method != http.MethodPost || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || req.Body == nil {
		return nil, invalid
	}
	q := req.URL.Query()
	if q.Get("fields") != string(t.view) || q.Get("alt") != "json" || q.Get("prettyPrint") != "false" || len(q) != 3 || len(q["fields"]) != 1 || len(q["alt"]) != 1 || len(q["prettyPrint"]) != 1 {
		return nil, invalid
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, googleIdentityLimit+1))
	closeErr := req.Body.Close()
	var input googleProjectPolicyRequest
	if err != nil || closeErr != nil || len(body) > googleIdentityLimit || decodeVersionJSON(body, &input) != nil || !backupAuditExactJSON(body, "options requestedPolicyVersion") || input.Options.Version != 3 {
		return nil, invalid
	}
	forwarded := req.Clone(req.Context())
	forwarded.Body = io.NopCloser(bytes.NewReader(body))
	response, err := t.base.RoundTrip(forwarded)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, invalid
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, (256<<10)+1))
	_ = response.Body.Close()
	if err != nil || len(raw) > 256<<10 || req.Context().Err() != nil {
		return nil, invalid
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		if t.view.validate(raw) != nil {
			return nil, invalid
		}
		t.raw = raw
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
