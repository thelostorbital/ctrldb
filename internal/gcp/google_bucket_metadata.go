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
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	storage "google.golang.org/api/storage/v1"
)

func (c *ReadClient) readBackupBucketMetadata(ctx context.Context, common commandContext, bucket string) ([]byte, error) {
	if c == nil || ctx == nil || ctx.Err() != nil || !storageBucketNamePattern.MatchString(bucket) || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errBackupDeny
	}
	if c.googleIdentity == nil {
		return c.run(ctx, "BackupBucketV1", globalArguments(common, "storage", "buckets", "describe", "gs://"+bucket, "--raw", "--format="+backupBucketProjection))
	}
	bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
	defer cancel()
	// Each side of the caller's identity/settings bracket must observe afresh.
	return c.googleIdentity.bucketMetadata(bounded, googleIdentityTarget{common.account, common.project, common.projectNumber}, bucket)
}

func bucketMetadataFields() string {
	return strings.TrimSuffix(strings.TrimPrefix(backupBucketProjection, "json("), ")")
}

func (r *googleIdentityReader) bucketMetadata(ctx context.Context, target googleIdentityTarget, bucket string) ([]byte, error) {
	return r.readBucketMetadata(ctx, target, bucket, false)
}

func (r *googleIdentityReader) readBucketMetadata(ctx context.Context, target googleIdentityTarget, bucket string, withLabels bool) ([]byte, error) {
	if !storageBucketNamePattern.MatchString(bucket) {
		return nil, errBackupDeny
	}
	creds, err := r.identityCredentials(ctx, target)
	if err != nil {
		return nil, err
	}
	defer r.closeIdle()
	if _, err = r.readWithCredentials(ctx, target, creds); err != nil {
		return nil, err
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleBucketMetadataHTTP{base: r.base, bucket: bucket, withLabels: withLabels}
	client, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{target.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return nil, errBackupDeny
	}
	client.Timeout = 30 * time.Second
	client.CheckRedirect = noGoogleIdentityRedirect
	api, err := storage.NewService(ctx, option.WithHTTPClient(client), option.WithEndpoint("https://storage.googleapis.com/storage/v1/"), option.WithLogger(logger))
	if err != nil {
		return nil, errBackupDeny
	}
	// Read the current live incarnation. The caller checks original generation;
	// selecting a soft-deleted generation could hide a replacement live bucket.
	// Generated Do performs one request. Preserve raw presence and numeric values
	// for the existing canonical comparison rather than reserializing Bucket.
	result, err := api.Buckets.Get(bucket).Fields(googleapi.Field(transport.fields())).Context(ctx).Do()
	if err != nil || result == nil || ctx.Err() != nil || len(transport.raw) == 0 {
		return nil, errBackupDeny
	}
	return transport.raw, nil
}

type googleBucketMetadataHTTP struct {
	base       http.RoundTripper
	bucket     string
	raw        []byte
	withLabels bool
}

func (t *googleBucketMetadataHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google bucket metadata transport rejected")
	if req == nil || req.URL == nil || !storageBucketNamePattern.MatchString(t.bucket) || req.URL.Scheme != "https" || req.URL.Host != "storage.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/storage/v1/b/"+t.bucket || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" {
		return nil, invalid
	}
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || len(q) != 3 || len(q["fields"]) != 1 || q.Get("fields") != t.fields() || len(q["alt"]) != 1 || q.Get("alt") != "json" || len(q["prettyPrint"]) != 1 || q.Get("prettyPrint") != "false" {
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
		if !validBucketMetadataResponse(raw, t.withLabels) {
			return nil, invalid
		}
		t.raw = raw
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}

func (t *googleBucketMetadataHTTP) fields() string {
	if t.withLabels {
		return bucketMetadataFields() + ",labels"
	}
	return bucketMetadataFields()
}

// Labels are a provider-defined string map, not additional bucket schema keys.
// Validate the original bytes before removing the map for the existing strict
// metadata-key check; never normalize null values into empty label strings.
func validBucketMetadataResponse(raw []byte, withLabels bool) bool {
	if !withLabels {
		var wire backupBucketWire
		return decodeNetworkProviderJSON(raw, &wire) == nil && backupBucketExactKeys(raw)
	}
	var wire struct {
		backupBucketWire
		Labels map[string]string `json:"labels"`
	}
	var fields map[string]json.RawMessage
	if decodeNetworkProviderJSON(raw, &wire) != nil || json.Unmarshal(raw, &fields) != nil || fields == nil {
		return false
	}
	if labels, ok := fields["labels"]; ok {
		var values map[string]json.RawMessage
		if json.Unmarshal(labels, &values) != nil || values == nil {
			return false
		}
		for _, value := range values {
			if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				return false
			}
		}
	}
	delete(fields, "labels")
	base, err := json.Marshal(fields)
	return err == nil && backupBucketExactKeys(base)
}

func (c *ReadClient) readCreatedControlBucketMetadata(ctx context.Context, common commandContext, bucket string) ([]byte, error) {
	if c == nil || ctx == nil || ctx.Err() != nil || !storageBucketNamePattern.MatchString(bucket) || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errControlBucketInsert
	}
	if c.googleIdentity == nil {
		return c.run(ctx, "CreatedControlBucketV1", globalArguments(common, "storage", "buckets", "describe", "gs://"+bucket, "--raw", "--format="+strings.TrimSuffix(backupBucketProjection, ")")+",labels)"))
	}
	bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
	defer cancel()
	return c.googleIdentity.readBucketMetadata(bounded, googleIdentityTarget{common.account, common.project, common.projectNumber}, bucket, true)
}

func (c *ReadClient) readCreatedAuditBucketMetadata(ctx context.Context, common commandContext, bucket string) ([]byte, error) {
	if c == nil || ctx == nil || ctx.Err() != nil || !storageBucketNamePattern.MatchString(bucket) || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errAuditBucketInsert
	}
	if c.googleIdentity == nil {
		return c.run(ctx, "CreatedAuditBucketV1", globalArguments(common, "storage", "buckets", "describe", "gs://"+bucket, "--raw", "--format="+strings.TrimSuffix(backupBucketProjection, ")")+",labels)"))
	}
	bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
	defer cancel()
	return c.googleIdentity.readBucketMetadata(bounded, googleIdentityTarget{common.account, common.project, common.projectNumber}, bucket, true)
}
