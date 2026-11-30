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
	transfer "cloud.google.com/go/storagetransfer/apiv1"
	"cloud.google.com/go/storagetransfer/apiv1/storagetransferpb"
	"github.com/googleapis/gax-go/v2"
	"github.com/thelostorbital/ctrldb/internal/runner"
	"google.golang.org/api/option"
)

type googleBackupTransferJobTarget struct {
	Identity googleIdentityTarget
	Name     string
}

func (t googleBackupTransferJobTarget) valid() bool {
	return accountPattern.MatchString(t.Identity.Account) && iamProjectIDPattern.MatchString(t.Identity.Project) && validNetworkID(t.Identity.ProjectNumber) && backupTransferName.MatchString(t.Name)
}
func (t googleBackupTransferJobTarget) resource() string {
	return "transferJobs/" + t.Name
}

func (c *ReadClient) googleBackupTransferJob(ctx context.Context, common commandContext, name string) ([]byte, error) {
	target := googleBackupTransferJobTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, name}
	if c == nil || ctx == nil || ctx.Err() != nil || !target.valid() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errBackupDeny
	}
	if c.googleIdentity == nil {
		return c.run(ctx, "BackupTransferJob", globalArguments(common, "transfer", "jobs", "describe", target.resource(), "--format=json"))
	}
	result, err := c.reusedReadFor(ctx, "google-backup-transfer-job", target, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.backupTransferJob(bounded, target)
		return runner.Result{Stdout: raw}, err
	})
	return result.Stdout, err
}

func (r *googleIdentityReader) backupTransferJob(ctx context.Context, target googleBackupTransferJobTarget) ([]byte, error) {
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
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleBackupTransferJobHTTP{base: r.base, target: target}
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
	api, err := transfer.NewRESTClient(ctx, option.WithHTTPClient(client), option.WithEndpoint("https://storagetransfer.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, errBackupDeny
	}
	defer func() { _ = api.Close() }()
	// Preserve the full raw JSON for CompareJob; protobuf defaults and
	// enum serialization must not change the existing canonical observation.
	_, err = api.GetTransferJob(ctx, &storagetransferpb.GetTransferJobRequest{JobName: target.resource(), ProjectId: target.Identity.Project}, gax.WithRetry(func() gax.Retryer { return nil }))
	if err != nil || ctx.Err() != nil || len(transport.raw) == 0 {
		return nil, errBackupDeny
	}
	return transport.raw, nil
}

type googleBackupTransferJobHTTP struct {
	base   http.RoundTripper
	target googleBackupTransferJobTarget
	raw    []byte
}

func (t *googleBackupTransferJobHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google backup transfer job transport rejected")
	if req == nil || req.URL == nil || !t.target.valid() || req.URL.Scheme != "https" || req.URL.Host != "storagetransfer.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/v1/"+t.target.resource() || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" {
		return nil, invalid
	}
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || len(q) != 2 || len(q["$alt"]) != 1 || q.Get("$alt") != "json;enum-encoding=int" || len(q["projectId"]) != 1 || q.Get("projectId") != t.target.Identity.Project {
		return nil, invalid
	}
	projected := req.Clone(req.Context())
	// Preserve the SDK's named enums and full response. A field projection could
	// conceal an unexpected schedule, source, sink or deletion policy.
	q.Del("$alt")
	q.Set("alt", "json")
	projected.URL.RawQuery = q.Encode()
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
		t.raw = raw
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
