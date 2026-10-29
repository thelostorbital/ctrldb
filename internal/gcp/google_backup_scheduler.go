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
	scheduler "cloud.google.com/go/scheduler/apiv1"
	"cloud.google.com/go/scheduler/apiv1/schedulerpb"
	"github.com/googleapis/gax-go/v2"
	"github.com/thelostorbital/ctrldb/internal/runner"
	"google.golang.org/api/option"
)

const googleBackupSchedulerFields = "name,description,schedule,timeZone,userUpdateTime,state,retryConfig,attemptDeadline,httpTarget,pubsubTarget,appEngineHttpTarget"

type googleBackupSchedulerTarget struct {
	Identity     googleIdentityTarget
	Region, Name string
}

func (t googleBackupSchedulerTarget) valid() bool {
	return accountPattern.MatchString(t.Identity.Account) && iamProjectIDPattern.MatchString(t.Identity.Project) && validNetworkID(t.Identity.ProjectNumber) && networkRegionPattern.MatchString(t.Region) && backupTransferName.MatchString(t.Name)
}
func (t googleBackupSchedulerTarget) resource() string {
	return "projects/" + t.Identity.Project + "/locations/" + t.Region + "/jobs/" + t.Name
}

func (c *ReadClient) googleBackupScheduler(ctx context.Context, common commandContext, region, name string) ([]byte, error) {
	target := googleBackupSchedulerTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, region, name}
	if c == nil || ctx == nil || ctx.Err() != nil || !target.valid() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errBackupDeny
	}
	if c.googleIdentity == nil {
		return c.run(ctx, "BackupScheduler", globalArguments(common, "scheduler", "jobs", "describe", name, "--location="+region, "--format="+backupSchedulerProjection))
	}
	result, err := c.reusedReadFor(ctx, "google-backup-scheduler", target, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.backupScheduler(bounded, target)
		return runner.Result{Stdout: raw}, err
	})
	return result.Stdout, err
}

func (r *googleIdentityReader) backupScheduler(ctx context.Context, target googleBackupSchedulerTarget) ([]byte, error) {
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
	transport := &googleBackupSchedulerHTTP{base: r.base, target: target}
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
	api, err := scheduler.NewCloudSchedulerRESTClient(ctx, option.WithHTTPClient(client), option.WithEndpoint("https://cloudscheduler.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, errBackupDeny
	}
	defer func() { _ = api.Close() }()
	// Preserve raw projected JSON for CompareScheduler; protobuf defaults and
	// enum serialization must not change the existing canonical observation.
	_, err = api.GetJob(ctx, &schedulerpb.GetJobRequest{Name: target.resource()}, gax.WithRetry(func() gax.Retryer { return nil }))
	if err != nil || ctx.Err() != nil || len(transport.raw) == 0 {
		return nil, errBackupDeny
	}
	return transport.raw, nil
}

type googleBackupSchedulerHTTP struct {
	base   http.RoundTripper
	target googleBackupSchedulerTarget
	raw    []byte
}

func (t *googleBackupSchedulerHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google backup scheduler transport rejected")
	if req == nil || req.URL == nil || !t.target.valid() || req.URL.Scheme != "https" || req.URL.Host != "cloudscheduler.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/v1/"+t.target.resource() || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" {
		return nil, invalid
	}
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || len(q) != 1 || len(q["$alt"]) != 1 || q.Get("$alt") != "json;enum-encoding=int" {
		return nil, invalid
	}
	projected := req.Clone(req.Context())
	// The existing SDK projection uses named enums and includes every alternative
	// target. Projecting only the intended HTTP target could conceal drift.
	projected.URL.RawQuery = url.Values{"alt": []string{"json"}, "fields": []string{googleBackupSchedulerFields}}.Encode()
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
