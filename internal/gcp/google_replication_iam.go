// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	"github.com/thelostorbital/ctrldb/internal/runner"
	"google.golang.org/api/option"
	troubleshooter "google.golang.org/api/policytroubleshooter/v3beta"
)

// Preserve the existing caller's request, runtime and outer timeout bounds.
func (r backupAccessReader) googleReplicationIAM(ctx context.Context, target sdkReplicationIAMTarget) (runner.Result, error) {
	if r.client == nil || r.client.googleIdentity == nil || ctx == nil || ctx.Err() != nil || !target.valid() || runner.ValidateRequest(r.request) != nil || !r.runtime.matches(r.client.boundary) {
		return runner.Result{}, errBackupDeny
	}
	environment, err := runner.EnvironmentStrings(r.request)
	if err != nil || r.request.Executable != r.client.boundary.configuredExecutable || !equalStrings(environment, r.client.boundary.environment) {
		return runner.Result{}, errBackupDeny
	}
	bounded, cancel := context.WithTimeout(ctx, r.request.Timeout)
	defer cancel()
	raw, err := r.client.googleIdentity.replicationIAM(bounded, target, r.common.projectNumber)
	if err != nil || int64(len(raw)) > r.request.StdoutLimitBytes || bounded.Err() != nil {
		return runner.Result{}, errBackupDeny
	}
	return runner.Result{Stdout: raw}, nil
}

func (r *googleIdentityReader) replicationIAM(ctx context.Context, target sdkReplicationIAMTarget, projectNumber string) ([]byte, error) {
	if !target.valid() {
		return nil, projectIAMError(ReadFailureInvalid)
	}
	identityTarget := googleIdentityTarget{Account: target.Account, Project: target.Project, ProjectNumber: projectNumber}
	creds, err := r.identityCredentials(ctx, identityTarget)
	if err != nil {
		return nil, err
	}
	defer r.closeIdle()
	if _, err := r.readWithCredentials(ctx, identityTarget, creds); err != nil {
		return nil, err
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleReplicationIAMHTTP{base: r.base, target: target}
	client, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{target.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, projectIAMError(ReadFailureProcess)
	}
	client.Timeout = 30 * time.Second
	client.CheckRedirect = noGoogleIdentityRedirect
	api, err := troubleshooter.NewService(ctx, option.WithHTTPClient(client), option.WithEndpoint("https://policytroubleshooter.googleapis.com/"), option.WithLogger(logger))
	if err != nil {
		return nil, projectIAMError(ReadFailureProcess)
	}
	// The sole POST capability evaluates a fixed tuple; it cannot change IAM.
	// Do dispatches once. Fresh repeated observations belong to the caller.
	// Use the existing worker/process quota window. Queue time consumes the
	// caller deadline, but must not consume the separate HTTP request timeout.
	if err := sharedTroubleshooterPacer.wait(ctx, target.Project); err != nil {
		return nil, projectIAMError(ReadFailureProcess)
	}
	result, err := api.Iam.Troubleshoot(&troubleshooter.GoogleCloudPolicytroubleshooterIamV3betaTroubleshootIamPolicyRequest{
		AccessTuple: &troubleshooter.GoogleCloudPolicytroubleshooterIamV3betaAccessTuple{
			Principal: target.Principal, FullResourceName: target.Resource, Permission: target.Permission,
		},
	}).Fields(googleProjectIAMProjection).Context(ctx).Do()
	if err != nil || result == nil || ctx.Err() != nil || len(transport.canonical) == 0 {
		return nil, projectIAMError(ReadFailureProcess)
	}
	return transport.canonical, nil
}

type googleReplicationIAMHTTP struct {
	base      http.RoundTripper
	target    sdkReplicationIAMTarget
	canonical []byte
}

func (t *googleReplicationIAMHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("Google replication IAM transport rejected")
	if req == nil || req.URL == nil || req.URL.Scheme != "https" || req.URL.Host != "policytroubleshooter.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/v3beta/iam:troubleshoot" || req.Method != http.MethodPost || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || req.Body == nil || !t.target.valid() {
		return nil, invalid
	}
	q, queryErr := url.ParseQuery(req.URL.RawQuery)
	if queryErr != nil || q.Get("fields") != googleProjectIAMProjection || q.Get("alt") != "json" || q.Get("prettyPrint") != "false" {
		return nil, invalid
	}
	for key, values := range q {
		if len(values) != 1 || (key != "fields" && key != "alt" && key != "prettyPrint") {
			return nil, invalid
		}
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, googleIdentityLimit+1))
	closeErr := req.Body.Close()
	var input struct {
		Tuple googleProjectIAMTuple `json:"accessTuple"`
	}
	if err != nil || closeErr != nil || len(body) > googleIdentityLimit || decodeVersionJSON(body, &input) != nil || !backupAuditExactJSON(body, "accessTuple principal fullResourceName permission") || input.Tuple.Principal != t.target.Principal || input.Tuple.Resource != t.target.Resource || input.Tuple.Permission != t.target.Permission {
		return nil, invalid
	}
	forwarded := req.Clone(req.Context())
	forwarded.Body = io.NopCloser(bytes.NewReader(body))
	response, err := t.base.RoundTrip(forwarded)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			response.Body.Close()
		}
		return nil, invalid
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, readStdoutLimit+1))
	response.Body.Close()
	if err != nil || len(raw) > readStdoutLimit || req.Context().Err() != nil {
		return nil, invalid
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		var wire struct {
			Tuple   googleProjectIAMTuple `json:"accessTuple"`
			Overall string                `json:"overallAccessState"`
			Allow   struct {
				State string `json:"allowAccessState"`
			} `json:"allowPolicyExplanation"`
			Deny struct {
				State string `json:"denyAccessState"`
			} `json:"denyPolicyExplanation"`
			PAB struct {
				State string `json:"principalAccessBoundaryAccessState"`
			} `json:"pabPolicyExplanation"`
		}
		if decodeVersionJSON(raw, &wire) != nil || !backupAuditExactJSON(raw, "accessTuple principal fullResourceName permission overallAccessState allowPolicyExplanation allowAccessState denyPolicyExplanation denyAccessState pabPolicyExplanation principalAccessBoundaryAccessState") {
			return nil, invalid
		}
		d := projectIAMDecision{Overall: wire.Overall, Allow: wire.Allow.State, Deny: wire.Deny.State, Boundary: wire.PAB.State}
		d.Tuple.Principal, d.Tuple.Resource, d.Tuple.Permission = wire.Tuple.Principal, wire.Tuple.Resource, wire.Tuple.Permission
		canonical, err := json.Marshal(d)
		if err != nil {
			return nil, invalid
		}
		if _, err := parseIAMDecision(canonical, t.target.Principal, t.target.Resource, t.target.Permission); err != nil {
			return nil, invalid
		}
		t.canonical = canonical
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
