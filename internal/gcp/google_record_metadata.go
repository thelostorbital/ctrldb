// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/runner"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	storage "google.golang.org/api/storage/v1"
)

// Other record workflows still use the SDK metadata reader until their own
// caller verification slices. Both paths share the unchanged domain parser.
func (c *ReadClient) readCurrentDeploymentLockMetadata(ctx context.Context, runtime sdkRuntime, target sdkRecordReadTarget, projectNumber string) ([]byte, control.ObjectDescriptor, bool, error) {
	raw, err := c.readCurrentRecordMetadata(ctx, runtime, target, projectNumber)
	if err != nil {
		return nil, control.ObjectDescriptor{}, false, errDeploymentLockInsert
	}
	return parseDeploymentLockMetadata(raw, target)
}

const recordMetadataLimit = 16 << 10
const recordMetadataFields = "bucket,name,generation,metageneration,size,crc32c,timeCreated"

// Keep the existing process/session binding during incremental migration. The
// selected native branch never retries through the SDK after a failed read.
func (c *ReadClient) readCurrentRecordMetadata(ctx context.Context, runtime sdkRuntime, target sdkRecordReadTarget, projectNumber string) ([]byte, error) {
	if c == nil || ctx == nil || ctx.Err() != nil || target.Mode != "get" || !target.valid() || !runtime.matches(c.boundary) {
		return nil, errDeploymentLockInsert
	}
	request := runner.Request{Executable: c.executable, Environment: append([]runner.EnvironmentVariable(nil), c.environment...), Timeout: c.commandTimeout, StdoutLimitBytes: recordMetadataLimit, StderrLimitBytes: 1024}
	environment, err := runner.EnvironmentStrings(request)
	if runner.ValidateRequest(request) != nil || err != nil || request.Executable != c.boundary.configuredExecutable || !equalStrings(environment, c.boundary.environment) {
		return nil, errDeploymentLockInsert
	}
	if c.googleIdentity == nil {
		result, err := c.boundary.runSDKRecordRead(ctx, request, runtime, target)
		if err != nil || result.Stderr.String() != "" {
			return nil, errDeploymentLockInsert
		}
		return bytes.Clone(result.Stdout), nil
	}
	if !iamUniqueIDPattern.MatchString(projectNumber) || c.commandTimeout > readTimeout {
		return nil, errDeploymentLockInsert
	}
	bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
	defer cancel()
	return c.googleIdentity.currentRecordMetadata(bounded, googleIdentityTarget{target.Account, target.Project, projectNumber}, target.Bucket, target.Object)
}

func (r *googleIdentityReader) currentRecordMetadata(ctx context.Context, identity googleIdentityTarget, bucket, object string) ([]byte, error) {
	if !storageBucketNamePattern.MatchString(bucket) || !storageObjectNamePattern.MatchString(object) || !iamUniqueIDPattern.MatchString(identity.ProjectNumber) {
		return nil, errDeploymentLockInsert
	}
	creds, err := r.identityCredentials(ctx, identity)
	if err != nil {
		return nil, errDeploymentLockInsert
	}
	defer r.closeIdle()
	if _, err = r.readWithCredentials(ctx, identity, creds); err != nil {
		return nil, errDeploymentLockInsert
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleRecordMetadataHTTP{base: r.base, bucket: bucket, object: object}
	client, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{identity.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return nil, errDeploymentLockInsert
	}
	client.Timeout = 30 * time.Second
	client.CheckRedirect = noGoogleIdentityRedirect
	api, err := storage.NewService(ctx, option.WithHTTPClient(client), option.WithEndpoint("https://storage.googleapis.com/storage/v1/"), option.WithLogger(logger))
	if err != nil {
		return nil, errDeploymentLockInsert
	}
	// Observe the current live version on both sides of the caller's pinned
	// media read. A generation selector here could conceal a replacement.
	// Generated Do sends one request; only this exact object's 404 is absence.
	result, err := api.Objects.Get(bucket, object).Fields(googleapi.Field(recordMetadataFields)).Context(ctx).Do()
	var apiError *googleapi.Error
	if ctx.Err() == nil && transport.absent && errors.As(err, &apiError) && apiError.Code == http.StatusNotFound {
		return []byte("[]\n"), nil
	}
	if err != nil || result == nil || ctx.Err() != nil || len(transport.raw) == 0 {
		return nil, errDeploymentLockInsert
	}
	return transport.raw, nil
}

type googleRecordMetadataHTTP struct {
	base           http.RoundTripper
	bucket, object string
	raw            []byte
	absent         bool
}

func (t *googleRecordMetadataHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google record metadata transport rejected")
	path := "/storage/v1/b/" + t.bucket + "/o/" + url.PathEscape(t.object)
	if req == nil || req.URL == nil || !storageBucketNamePattern.MatchString(t.bucket) || !storageObjectNamePattern.MatchString(t.object) || req.URL.Scheme != "https" || req.URL.Host != "storage.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != path || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" || req.Header.Get("Range") != "" {
		return nil, invalid
	}
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || len(q) != 3 || len(q["fields"]) != 1 || q.Get("fields") != recordMetadataFields || len(q["alt"]) != 1 || q.Get("alt") != "json" || len(q["prettyPrint"]) != 1 || q.Get("prettyPrint") != "false" {
		return nil, invalid
	}
	response, err := t.base.RoundTrip(req)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, invalid
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, recordMetadataLimit+1))
	_ = response.Body.Close()
	if err != nil || len(raw) > recordMetadataLimit || req.Context().Err() != nil {
		return nil, invalid
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		t.raw, err = googleRecordMetadataJSON(raw, t.bucket, t.object)
		if err != nil {
			return nil, invalid
		}
	}
	t.absent = response.StatusCode == http.StatusNotFound
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}

// The embedded SDK reader emits this ordered array, renames crc32c, and uses
// apitools' UTC microsecond timestamp spelling. These bytes enter durable
// records; retain them instead of serializing the generated Object struct.
func googleRecordMetadataJSON(raw []byte, bucket, object string) ([]byte, error) {
	var w struct {
		Bucket         string `json:"bucket"`
		Name           string `json:"name"`
		Generation     string `json:"generation"`
		Metageneration string `json:"metageneration"`
		Size           string `json:"size"`
		CRC32C         string `json:"crc32c"`
		TimeCreated    string `json:"timeCreated"`
	}
	if len(raw) > recordMetadataLimit || decodeNetworkProviderJSON(raw, &w) != nil || !backupAuditExactJSON(raw, "bucket name generation metageneration size crc32c timeCreated") || w.Bucket != bucket || w.Name != object {
		return nil, errDeploymentLockInsert
	}
	for _, number := range []*string{&w.Generation, &w.Metageneration, &w.Size} {
		n, err := strconv.ParseInt(*number, 10, 64)
		if err != nil || n < 0 || (number != &w.Size && n == 0) {
			return nil, errDeploymentLockInsert
		}
		*number = strconv.FormatInt(n, 10)
	}
	crc, err := base64.StdEncoding.DecodeString(w.CRC32C)
	if err != nil || len(crc) != 4 {
		return nil, errDeploymentLockInsert
	}
	created, err := time.Parse(time.RFC3339Nano, w.TimeCreated)
	if err != nil || created.IsZero() {
		return nil, errDeploymentLockInsert
	}
	_, offset := created.Zone()
	if offset != 0 {
		return nil, errDeploymentLockInsert
	}
	// apitools warns on >6 fractional digits, including extra zeroes. The
	// existing caller rejects stderr, so do not silently truncate them here.
	if dot := strings.IndexAny(w.TimeCreated, ".,"); dot >= 0 {
		end := dot + 1
		for end < len(w.TimeCreated) && w.TimeCreated[end] >= '0' && w.TimeCreated[end] <= '9' {
			end++
		}
		if end-dot-1 > 6 {
			return nil, errDeploymentLockInsert
		}
	}
	layout := "2006-01-02T15:04:05"
	if created.Nanosecond() != 0 {
		layout += ".000000"
	}
	w.TimeCreated = created.UTC().Format(layout) + "+00:00"
	keys := []string{"bucket", "name", "generation", "metageneration", "size", "crc32c_hash", "timeCreated"}
	values := []string{w.Bucket, w.Name, w.Generation, w.Metageneration, w.Size, w.CRC32C, w.TimeCreated}
	parts := make([]string, len(keys))
	for i, key := range keys {
		value, err := json.Marshal(values[i])
		if err != nil {
			return nil, errDeploymentLockInsert
		}
		parts[i] = strconv.Quote(key) + ": " + string(value)
	}
	normalized := []byte("[{" + strings.Join(parts, ", ") + "}]\n")
	if len(normalized) > recordMetadataLimit {
		return nil, errDeploymentLockInsert
	}
	return normalized, nil
}
