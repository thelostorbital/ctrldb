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

type projectPolicyView string

const (
	projectPolicyAudit    projectPolicyView = "etag,auditConfigs"
	projectPolicyBindings projectPolicyView = "bindings,etag,version"
)

func (v projectPolicyView) valid() bool { return v == projectPolicyAudit || v == projectPolicyBindings }
func (v projectPolicyView) validate(raw []byte) error {
	switch v {
	case projectPolicyAudit:
		_, err := parseBackupAuditPolicy(raw)
		return err
	case projectPolicyBindings:
		if !backupAuditExactJSON(raw, "bindings role members condition expression title description etag version") {
			return errIAMParse
		}
		_, err := iamParsePolicy(raw)
		return err
	default:
		return errIAMParse
	}
}

type googleProjectPolicyTarget struct {
	Identity googleIdentityTarget
	View     projectPolicyView
}

func (c *ReadClient) readProjectPolicy(ctx context.Context, common commandContext, view projectPolicyView) ([]byte, error) {
	if !view.valid() {
		return nil, errIAMParse
	}
	if c.googleIdentity == nil {
		return c.run(ctx, "project IAM policy", globalArguments(common, "projects", "get-iam-policy", common.project, "--format=json("+string(view)+")"))
	}
	if ctx == nil || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errIAMParse
	}
	target := googleProjectPolicyTarget{googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}, view}
	result, err := c.reusedRead(ctx, "google-project-policy", target, []string{"iam", "identity"}, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.projectPolicy(bounded, target)
		return runner.Result{Stdout: raw}, err
	})
	return result.Stdout, err
}

func (r *googleIdentityReader) projectPolicy(ctx context.Context, target googleProjectPolicyTarget) ([]byte, error) {
	return r.projectPolicyWithLimit(ctx, target, 256<<10)
}

// The two existing callers have distinct response bounds. Preserve both rather
// than narrowing IAMClient's policy reconciliation or widening audit reads.
func (r *googleIdentityReader) projectPolicyWithLimit(ctx context.Context, target googleProjectPolicyTarget, responseLimit int64) ([]byte, error) {
	if !target.View.valid() || (responseLimit != 256<<10 && responseLimit != iamStdoutLimit) || (responseLimit == iamStdoutLimit && target.View != projectPolicyBindings) {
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
	transport := &googleProjectPolicyHTTP{base: r.base, project: identity.Project, view: target.View, responseLimit: responseLimit}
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
	policy, err := api.Projects.GetIamPolicy(identity.Project, &resourcemanager.GetIamPolicyRequest{Options: &resourcemanager.GetPolicyOptions{RequestedPolicyVersion: 3}}).Fields(googleapi.Field(target.View)).Context(ctx).Do()
	if err != nil || policy == nil || ctx.Err() != nil || len(transport.raw) == 0 {
		return nil, errIAMParse
	}
	return transport.raw, nil
}

type googleProjectPolicyRequest struct {
	Options struct {
		Version int64 `json:"requestedPolicyVersion"`
	} `json:"options"`
}
type googleProjectPolicyHTTP struct {
	base          http.RoundTripper
	project       string
	view          projectPolicyView
	responseLimit int64
	raw           []byte
}

func (t *googleProjectPolicyHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("Google project policy transport rejected")
	if (t.responseLimit != 0 && t.responseLimit != 256<<10 && t.responseLimit != iamStdoutLimit) || (t.responseLimit == iamStdoutLimit && t.view != projectPolicyBindings) || req == nil || req.URL == nil || !t.view.valid() || !runProjectPattern.MatchString(t.project) || req.URL.Scheme != "https" || req.URL.Host != "cloudresourcemanager.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/v1/projects/"+t.project+":getIamPolicy" || req.Method != http.MethodPost || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || req.Body == nil {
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
	limit := t.responseLimit
	if limit == 0 {
		limit = 256 << 10
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	_ = response.Body.Close()
	if err != nil || int64(len(raw)) > limit || req.Context().Err() != nil {
		return nil, invalid
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		// IAMClient applies its original parser after this read. Audit and
		// inheritance retain their stricter size/cardinality validation here.
		if limit != iamStdoutLimit && t.view.validate(raw) != nil {
			return nil, invalid
		}
		t.raw = raw
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
