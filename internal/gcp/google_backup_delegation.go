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
	iam "google.golang.org/api/iam/v1"
	"google.golang.org/api/option"
)

const googleBackupDelegationLimit = 64 << 10

type googleNumericAccountPolicyTarget struct {
	Identity googleIdentityTarget
	UniqueID string
}

func (t googleNumericAccountPolicyTarget) valid() bool {
	return accountPattern.MatchString(t.Identity.Account) && runProjectPattern.MatchString(t.Identity.Project) && iamUniqueIDPattern.MatchString(t.UniqueID)
}
func (t googleNumericAccountPolicyTarget) name() string {
	return "projects/" + t.Identity.Project + "/serviceAccounts/" + t.UniqueID
}

var errGoogleNumericAccountPolicy = errors.New("google numeric account policy unavailable")

func (c *ReadClient) googleBackupDelegationPolicy(ctx context.Context, common commandContext, uniqueID string) ([]byte, error) {
	target := googleNumericAccountPolicyTarget{Identity: googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}, UniqueID: uniqueID}
	if ctx == nil || ctx.Err() != nil || !target.valid() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errBackupDeny
	}
	// Retain the prior service-account policy reuse and invalidation contract.
	result, err := c.reusedRead(ctx, "google-backup-delegation-policy", target, []string{"identity", "transfer"}, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.numericAccountPolicyDocument(bounded, target)
		return runner.Result{Stdout: raw}, err
	})
	if err != nil {
		return nil, errBackupDeny
	}
	return result.Stdout, nil
}

func (r *googleIdentityReader) numericAccountPolicyDocument(ctx context.Context, target googleNumericAccountPolicyTarget) ([]byte, error) {
	if !target.valid() {
		return nil, errGoogleNumericAccountPolicy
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
	transport := &googleNumericAccountPolicyHTTP{base: r.base, target: target}
	client, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{target.Identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, errGoogleNumericAccountPolicy
	}
	client.Timeout = 30 * time.Second
	client.CheckRedirect = noGoogleIdentityRedirect
	api, err := iam.NewService(ctx, option.WithHTTPClient(client), option.WithEndpoint("https://iam.googleapis.com/"), option.WithLogger(logger))
	if err != nil {
		return nil, errGoogleNumericAccountPolicy
	}
	// Read-only POST with an empty body and explicit version3. No cache or
	// retries or projection; preserve all fields for the strict delegation parser.
	account, err := api.Projects.ServiceAccounts.GetIamPolicy(target.name()).OptionsRequestedPolicyVersion(3).Context(ctx).Do()
	if err != nil || account == nil || ctx.Err() != nil || len(transport.raw) == 0 {
		return nil, errGoogleNumericAccountPolicy
	}
	return transport.raw, nil
}

type googleNumericAccountPolicyHTTP struct {
	base   http.RoundTripper
	target googleNumericAccountPolicyTarget
	raw    []byte
}

func (t *googleNumericAccountPolicyHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google IAM account policy transport rejected")
	if req == nil || req.URL == nil || !t.target.valid() || req.URL.Scheme != "https" || req.URL.Host != "iam.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/v1/"+t.target.name()+":getIamPolicy" || req.Method != http.MethodPost || (req.Body != nil && req.Body != http.NoBody) || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || req.Header.Get("If-None-Match") != "" {
		return nil, invalid
	}
	q := req.URL.Query()
	if q.Get("alt") != "json" || q.Get("prettyPrint") != "false" || q.Get("options.requestedPolicyVersion") != "3" || len(q["options.requestedPolicyVersion"]) != 1 || len(q) != 3 || len(q["alt"]) != 1 || len(q["prettyPrint"]) != 1 {
		return nil, invalid
	}
	response, err := t.base.RoundTrip(req)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, invalid
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, googleBackupDelegationLimit+1))
	_ = response.Body.Close()
	if err != nil || len(raw) > googleBackupDelegationLimit || req.Context().Err() != nil {
		return nil, invalid
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		t.raw = raw
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
