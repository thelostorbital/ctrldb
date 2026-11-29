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
	"strings"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	storage "google.golang.org/api/storage/v1"
)

// backupPITRObjectFields is the API field mask of backupPITRObjectProjection.
var backupPITRObjectFields = strings.TrimSuffix(strings.TrimPrefix(backupPITRObjectProjection, "json("), ")")

const backupPITRObjectLimit = 16 << 10

// readBackupPITRObjectMetadata returns the raw API object for the fixed PITR
// projection (gcloud --raw printed the same resource). Each call is a fresh,
// single read: the caller reads twice to detect change.
func (c *ReadClient) readBackupPITRObjectMetadata(ctx context.Context, common commandContext, bucket, object string) ([]byte, error) {
	if c == nil || ctx == nil || ctx.Err() != nil || !storageBucketNamePattern.MatchString(bucket) || !storageObjectNamePattern.MatchString(object) {
		return nil, errBackupDeny
	}
	if c.googleIdentity == nil {
		return c.run(ctx, "BackupPITRObject", globalArguments(common, "storage", "objects", "describe", objectURL(bucket, object), "--raw", "--format="+backupPITRObjectProjection))
	}
	if c.commandTimeout <= 0 || c.commandTimeout > readTimeout || !iamUniqueIDPattern.MatchString(common.projectNumber) {
		return nil, errBackupDeny
	}
	bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
	defer cancel()
	return c.googleIdentity.backupPITRObject(bounded, googleIdentityTarget{common.account, common.project, common.projectNumber}, bucket, object)
}

func (r *googleIdentityReader) backupPITRObject(ctx context.Context, identity googleIdentityTarget, bucket, object string) ([]byte, error) {
	creds, err := r.identityCredentials(ctx, identity)
	if err != nil {
		return nil, errBackupDeny
	}
	defer r.closeIdle()
	if _, err = r.readWithCredentials(ctx, identity, creds); err != nil {
		return nil, errBackupDeny
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleBackupPITRObjectHTTP{base: r.base, bucket: bucket, object: object}
	client, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{identity.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return nil, errBackupDeny
	}
	client.Timeout = 30 * time.Second
	client.CheckRedirect = noGoogleIdentityRedirect
	api, err := storage.NewService(ctx, option.WithHTTPClient(client), option.WithEndpoint("https://storage.googleapis.com/storage/v1/"), option.WithLogger(logger))
	if err != nil {
		return nil, errBackupDeny
	}
	// The live object (no generation selector); absence is a failure here.
	result, err := api.Objects.Get(bucket, object).Fields(googleapi.Field(backupPITRObjectFields)).Context(ctx).Do()
	if err != nil || result == nil || ctx.Err() != nil || len(transport.raw) == 0 {
		return nil, errBackupDeny
	}
	return bytes.Clone(transport.raw), nil
}

type googleBackupPITRObjectHTTP struct {
	base           http.RoundTripper
	bucket, object string
	raw            []byte
	used           bool
}

func (t *googleBackupPITRObjectHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google PITR object transport rejected")
	path := "/storage/v1/b/" + t.bucket + "/o/" + url.PathEscape(t.object)
	if t.used || req == nil || req.URL == nil || req.URL.Scheme != "https" || req.URL.Host != "storage.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != path || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || (req.Body != nil && req.Body != http.NoBody) {
		return nil, invalid
	}
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || len(q) != 3 || q.Get("fields") != backupPITRObjectFields || q.Get("alt") != "json" || q.Get("prettyPrint") != "false" {
		return nil, invalid
	}
	t.used = true
	response, err := t.base.RoundTrip(req)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, invalid
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, backupPITRObjectLimit+1))
	_ = response.Body.Close()
	if err != nil || len(raw) > backupPITRObjectLimit || req.Context().Err() != nil {
		return nil, invalid
	}
	if response.StatusCode == http.StatusOK {
		t.raw = bytes.Clone(raw)
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
