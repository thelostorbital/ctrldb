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
	"strings"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	iam "cloud.google.com/go/iam/apiv2"
	"cloud.google.com/go/iam/apiv2/iampb"
	"github.com/googleapis/gax-go/v2"
	"github.com/thelostorbital/ctrldb/internal/runner"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
)

type googleBackupDenyTarget struct {
	Identity googleIdentityTarget
	PolicyID string
}

func (t googleBackupDenyTarget) valid() bool {
	return iamUniqueIDPattern.MatchString(t.Identity.ProjectNumber) && backupPolicyID.MatchString(t.PolicyID)
}
func (t googleBackupDenyTarget) name() string {
	return "policies/cloudresourcemanager.googleapis.com%2Fprojects%2F" + t.Identity.ProjectNumber + "/denypolicies/" + t.PolicyID
}

func (c *ReadClient) readBackupDenyPolicy(ctx context.Context, common commandContext, id string) ([]byte, error) {
	target := googleBackupDenyTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, id}
	if !target.valid() {
		return nil, errBackupDeny
	}
	if ctx == nil || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errBackupDeny
	}
	result, err := c.reusedReadFor(ctx, "google-backup-deny", target, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, e := c.googleIdentity.backupDenyPolicy(bounded, target)
		return runner.Result{Stdout: raw}, e
	})
	return result.Stdout, err
}

func (r *googleIdentityReader) backupDenyPolicy(ctx context.Context, target googleBackupDenyTarget) ([]byte, error) {
	if !target.valid() {
		return nil, errBackupDeny
	}
	creds, err := r.identityCredentials(ctx, target.Identity)
	if err != nil {
		return nil, err
	}
	defer r.closeIdle()
	if _, err = r.readWithCredentials(ctx, target.Identity, creds); err != nil {
		return nil, err
	}
	return r.backupDenyPolicyWithCredentials(ctx, target, creds)
}

// The caller must verify this target with the same credentials before dispatch.
func (r *googleIdentityReader) backupDenyPolicyWithCredentials(ctx context.Context, target googleBackupDenyTarget, creds *auth.Credentials) ([]byte, error) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleBackupDenyHTTP{base: r.base, target: target}
	client, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{target.Identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, errBackupDeny
	}
	client.Timeout = 30 * time.Second
	client.CheckRedirect = noGoogleIdentityRedirect
	api, err := iam.NewPoliciesRESTClient(ctx, option.WithHTTPClient(client), option.WithEndpoint("https://iam.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, errBackupDeny
	}
	defer func() { _ = api.Close() }()
	// A quota answer (429) is resent with googleContextIAMRetry's bounded
	// backoff, like the IAM context reads. Live attempt 165 (17 Dec 2026)
	// stopped a VM restart before any host or VM change when one of these reads
	// was answered 429 while the restart's admission ran its parallel checks.
	var retry googleContextIAMRetry
	for {
		transport.raw = nil
		policy, err := api.GetPolicy(ctx, &iampb.GetPolicyRequest{Name: target.name()}, gax.WithRetry(func() gax.Retryer { return nil }))
		if err == nil && policy != nil && ctx.Err() == nil && len(transport.raw) > 0 {
			// Return original JSON, never a protobuf reconstruction. The existing caller
			// checks the exact UID, desired template, timestamps, etag and canonical hash.
			return transport.raw, nil
		}
		if err == nil || ctx.Err() != nil || !googleBackupDenyQuota(err) {
			return nil, errBackupDeny
		}
		delay, ok := retry.delay(err)
		if !ok || backupDenyQuotaWait(ctx, delay) != nil {
			return nil, errBackupDeny
		}
	}
}

// googleBackupDenyQuota reports a definite quota refusal; every other failure
// (including a client timeout) keeps its single attempt.
func googleBackupDenyQuota(err error) bool {
	var apiError *googleapi.Error
	return errors.As(err, &apiError) && apiError.Code == http.StatusTooManyRequests
}

// backupDenyQuotaWait waits out one quota backoff; tests replace it.
var backupDenyQuotaWait = func(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

type googleBackupDenyHTTP struct {
	base   http.RoundTripper
	target googleBackupDenyTarget
	raw    []byte
}

func (t *googleBackupDenyHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google backup deny transport rejected")
	// The attachment point is already URL-encoded inside the resource name;
	// GAPIC then escapes the percent signs while constructing the HTTP path.
	path := "/v2/" + strings.ReplaceAll(t.target.name(), "%", "%25")
	if req == nil || req.URL == nil || !t.target.valid() || req.URL.Scheme != "https" || req.URL.Host != "iam.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != path || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" {
		return nil, invalid
	}
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || len(q) != 1 || len(q["$alt"]) != 1 || q.Get("$alt") != "json;enum-encoding=int" {
		return nil, invalid
	}
	response, err := t.base.RoundTrip(req)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, invalid
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, (64<<10)+1))
	_ = response.Body.Close()
	if err != nil || len(raw) > 64<<10 || req.Context().Err() != nil {
		return nil, invalid
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		var fields map[string]json.RawMessage
		var name string
		if decodeNetworkProviderJSON(raw, &fields) != nil || fields == nil || json.Unmarshal(fields["name"], &name) != nil || name != t.target.name() {
			return nil, invalid
		}
		t.raw = raw
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
