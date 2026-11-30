// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	"github.com/thelostorbital/ctrldb/internal/runner"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	storage "google.golang.org/api/storage/v1"
)

const backupBucketPolicyLimit = 64 << 10

type googleBackupBucketPolicyTarget struct {
	Identity googleIdentityTarget
	Bucket   string
}

func (c *ReadClient) readBackupBucketPolicy(ctx context.Context, common commandContext, bucket string) ([]byte, error) {
	if c == nil || ctx == nil || ctx.Err() != nil || !storageBucketNamePattern.MatchString(bucket) || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errBackupDeny
	}
	if c.googleIdentity == nil {
		return c.run(ctx, "BackupBucketIAM", globalArguments(common, "storage", "buckets", "get-iam-policy", "gs://"+bucket, "--format=json"))
	}
	target := googleBackupBucketPolicyTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, bucket}
	// Bucket policy reads have the short duplicate window, not stable IAM reuse.
	result, err := c.reusedReadFor(ctx, "google-backup-bucket-policy", target, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.backupBucketPolicy(bounded, target)
		return runner.Result{Stdout: raw}, err
	})
	if err != nil {
		return nil, errBackupDeny
	}
	return result.Stdout, nil
}

func (r *googleIdentityReader) backupBucketPolicy(ctx context.Context, target googleBackupBucketPolicyTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !storageBucketNamePattern.MatchString(target.Bucket) {
		return nil, errBackupDeny
	}
	creds, err := r.identityCredentials(ctx, target.Identity)
	if err != nil {
		return nil, errBackupDeny
	}
	defer r.closeIdle()
	if _, err = r.readWithCredentials(ctx, target.Identity, creds); err != nil {
		return nil, errBackupDeny
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleBackupBucketPolicyHTTP{base: r.base, bucket: target.Bucket}
	hc, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{target.Identity.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return nil, errBackupDeny
	}
	hc.Timeout = 30 * time.Second
	hc.CheckRedirect = noGoogleIdentityRedirect
	api, err := storage.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://storage.googleapis.com/storage/v1/"), option.WithLogger(logger))
	if err != nil {
		return nil, errBackupDeny
	}
	// Match the SDK's version and partial response exactly. Generated Do sends
	// once; the transport also refuses redispatch. Keep SDK-compatible raw values
	// rather than hashing a generated Policy's default-valued reconstruction.
	policy, err := api.Buckets.GetIamPolicy(target.Bucket).OptionsRequestedPolicyVersion(3).Fields(googleapi.Field("bindings,etag")).Context(ctx).Do()
	if err != nil || policy == nil || ctx.Err() != nil || len(transport.raw) == 0 {
		return nil, errBackupDeny
	}
	return bytes.Clone(transport.raw), nil
}

type googleBackupBucketPolicyHTTP struct {
	base   http.RoundTripper
	bucket string
	used   atomic.Bool
	raw    []byte
}

func (t *googleBackupBucketPolicyHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || !storageBucketNamePattern.MatchString(t.bucket) || req.Method != http.MethodGet || req.URL.Scheme != "https" || req.URL.Host != "storage.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/storage/v1/b/"+t.bucket+"/iam" || (req.Host != "" && req.Host != req.URL.Host) || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" || req.Header.Get("Range") != "" || req.Header.Get("X-HTTP-Method-Override") != "" || req.Context().Err() != nil {
		return nil, errBackupDeny
	}
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || len(q) != 4 || len(q["fields"]) != 1 || q.Get("fields") != "bindings,etag" || len(q["optionsRequestedPolicyVersion"]) != 1 || q.Get("optionsRequestedPolicyVersion") != "3" || len(q["alt"]) != 1 || q.Get("alt") != "json" || len(q["prettyPrint"]) != 1 || q.Get("prettyPrint") != "false" || t.used.Swap(true) {
		return nil, errBackupDeny
	}
	res, err := t.base.RoundTrip(req)
	if err != nil || res == nil || res.Body == nil {
		if res != nil && res.Body != nil {
			_ = res.Body.Close()
		}
		return nil, errBackupDeny
	}
	raw, readErr := io.ReadAll(io.LimitReader(res.Body, backupBucketPolicyLimit+1))
	closeErr := res.Body.Close()
	if readErr != nil || closeErr != nil || req.Context().Err() != nil || res.StatusCode != http.StatusOK {
		return nil, errBackupDeny
	}
	normalized, err := googleBackupBucketPolicyJSON(raw)
	if err != nil {
		return nil, errBackupDeny
	}
	t.raw = normalized
	res.Body = io.NopCloser(bytes.NewReader(raw))
	return res, nil
}

func googleBackupBucketPolicyJSON(raw []byte) ([]byte, error) {
	var wire backupAllowPolicy
	if len(raw) > backupBucketPolicyLimit || !utf8.Valid(raw) || !teardownObjectsValidSurrogates(raw) || decodeNetworkProviderJSON(raw, &wire) != nil || !backupAllowExactKeys(raw) || len(wire.Bindings) == 0 || wire.Etag == "" {
		return nil, errBackupDeny
	}
	// Storage's SDK Policy.etag is a bytes field. Its JSON printer converts
	// standard base64 to URL-safe base64; this value enters the canonical hash.
	etag, err := base64.URLEncoding.DecodeString(wire.Etag)
	if err != nil {
		etag, err = base64.StdEncoding.DecodeString(wire.Etag)
	}
	if err != nil || len(etag) == 0 {
		return nil, errBackupDeny
	}
	bindings := make([]map[string]any, 0, len(wire.Bindings))
	for _, binding := range wire.Bindings {
		if binding.Role == "" || len(binding.Members) == 0 {
			return nil, errBackupDeny
		}
		for _, member := range binding.Members {
			if member == "" {
				return nil, errBackupDeny
			}
		}
		bindings = append(bindings, map[string]any{"role": binding.Role, "members": binding.Members})
	}
	fields := map[string]any{"bindings": bindings, "etag": base64.URLEncoding.EncodeToString(etag)}
	if wire.Version != nil {
		fields["version"] = *wire.Version
	}
	encoded, err := json.Marshal(fields)
	if err != nil {
		return nil, errBackupDeny
	}
	// Share the SDK printer compatibility boundary, including literal Unicode
	// separators, then enforce this caller's smaller policy limit.
	out, err := legacyProjectPolicyJSON(encoded)
	if err != nil || len(out) > backupBucketPolicyLimit {
		return nil, errBackupDeny
	}
	return out, nil
}
