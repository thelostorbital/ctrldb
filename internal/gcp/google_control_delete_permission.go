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
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/runner"
	"google.golang.org/api/option"
	storage "google.golang.org/api/storage/v1"
)

func (r backupAccessReader) readGoogleControlDeletePermission(ctx context.Context, target sdkControlDeletePermissionTarget) (controlDeletePermission, error) {
	fail := func() (controlDeletePermission, error) { return controlDeletePermission{}, errBackupDeny }
	if r.client == nil || r.client.googleIdentity == nil || ctx == nil || ctx.Err() != nil || !target.valid() || runner.ValidateRequest(r.request) != nil || !r.runtime.matches(r.client.boundary) {
		return fail()
	}
	environment, err := runner.EnvironmentStrings(r.request)
	if err != nil || r.request.Executable != r.client.boundary.configuredExecutable || !equalStrings(environment, r.client.boundary.environment) {
		return fail()
	}
	bounded, cancel := context.WithTimeout(ctx, r.request.Timeout)
	defer cancel()
	// Never reuse permission evidence. The existing caller brackets this read
	// with bucket/identity observations and applies its original deadline.
	raw, err := r.client.googleIdentity.controlDeletePermission(bounded, target)
	if err != nil || int64(len(raw)) > r.request.StdoutLimitBytes || bounded.Err() != nil {
		return fail()
	}
	return parseControlDeletePermission(raw, target)
}

func controlDeletePermissionEnvelope(target sdkControlDeletePermissionTarget, response []byte) ([]byte, error) {
	return json.Marshal(struct {
		Target   sdkControlDeletePermissionTarget `json:"target"`
		Response json.RawMessage                  `json:"response"`
	}{target, response})
}

func (r *googleIdentityReader) controlDeletePermission(ctx context.Context, target sdkControlDeletePermissionTarget) ([]byte, error) {
	if !target.valid() {
		return nil, errBackupDeny
	}
	encoded, err := json.Marshal(target)
	if err != nil || len(encoded) > 4096 {
		return nil, errBackupDeny
	}
	identity := googleIdentityTarget{target.Account, target.Project, target.ProjectNumber}
	creds, err := r.identityCredentials(ctx, identity)
	if err != nil {
		return nil, err
	}
	defer r.closeIdle()
	if _, err = r.readWithCredentials(ctx, identity, creds); err != nil {
		return nil, err
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleControlDeletePermissionHTTP{base: r.base, target: target}
	client, err := httptransport.NewClient(&httptransport.Options{
		Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:     http.Header{"X-Goog-User-Project": []string{target.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, errBackupDeny
	}
	client.Timeout = 30 * time.Second
	client.CheckRedirect = noGoogleIdentityRedirect
	api, err := storage.NewService(ctx, option.WithHTTPClient(client), option.WithEndpoint("https://storage.googleapis.com/storage/v1/"), option.WithLogger(logger))
	if err != nil {
		return nil, errBackupDeny
	}
	object, err := control.LockObjectName(target.Environment)
	if err != nil {
		return nil, errBackupDeny
	}
	// This is the exact object method, not bucket-level IAM. Generated Do sends
	// one GET, without retries, generation substitution or conditional caching.
	permission, err := api.Objects.TestIamPermissions(target.Bucket, object.String(), []string{"storage.objects.delete"}).Context(ctx).Do()
	if err != nil || permission == nil || ctx.Err() != nil || len(transport.raw) == 0 {
		return nil, errBackupDeny
	}
	return transport.raw, nil
}

type googleControlDeletePermissionHTTP struct {
	base   http.RoundTripper
	target sdkControlDeletePermissionTarget
	raw    []byte
}

func (t *googleControlDeletePermissionHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google object permission transport rejected")
	object, err := control.LockObjectName(t.target.Environment)
	if err != nil || !t.target.valid() {
		return nil, invalid
	}
	path := "/storage/v1/b/" + t.target.Bucket + "/o/" + url.PathEscape(object.String()) + "/iam/testPermissions"
	if req == nil || req.URL == nil || req.URL.Scheme != "https" || req.URL.Host != "storage.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != path || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" {
		return nil, invalid
	}
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || len(q) != 3 || len(q["permissions"]) != 1 || q.Get("permissions") != "storage.objects.delete" || len(q["alt"]) != 1 || q.Get("alt") != "json" || len(q["prettyPrint"]) != 1 || q.Get("prettyPrint") != "false" {
		return nil, invalid
	}
	response, err := t.base.RoundTrip(req)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, invalid
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 4097))
	_ = response.Body.Close()
	if err != nil || len(raw) > 4096 || req.Context().Err() != nil {
		return nil, invalid
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		envelope, err := controlDeletePermissionEnvelope(t.target, raw)
		if err != nil {
			return nil, invalid
		}
		if _, err := parseControlDeletePermission(envelope, t.target); err != nil {
			return nil, invalid
		}
		t.raw = envelope
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
