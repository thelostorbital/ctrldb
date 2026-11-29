// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	secretmanager "cloud.google.com/go/secretmanager/apiv1"
	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"github.com/googleapis/gax-go/v2"
	"github.com/thelostorbital/ctrldb/internal/runner"
	"google.golang.org/api/option"
)

type googleEscrowSecretMetadataTarget struct {
	Identity googleIdentityTarget
	Secret   string
}

func (t googleEscrowSecretMetadataTarget) resource() string {
	return "projects/" + t.Identity.Project + "/secrets/" + t.Secret
}

func (c *ReadClient) readEscrowSecretMetadata(ctx context.Context, common commandContext, name string) ([]byte, error) {
	if c == nil || ctx == nil || ctx.Err() != nil || !validTeardownSecretID(name) || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errEscrowSinks
	}
	if c.googleIdentity == nil {
		return c.run(ctx, "EscrowSecretSink", globalArguments(common, "secrets", "describe", name, "--format=json"))
	}
	target := googleEscrowSecretMetadataTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, name}
	// Preserve the stable SDK metadata cache. The two-observation caller
	// explicitly bypasses it; other callers must choose freshness deliberately.
	result, err := c.reusedRead(ctx, "google-escrow-secret-metadata", target, []string{"escrow", "iam"}, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.escrowSecretMetadata(bounded, target)
		return runner.Result{Stdout: raw}, err
	})
	return result.Stdout, err
}

func (r *googleIdentityReader) escrowSecretMetadata(ctx context.Context, target googleEscrowSecretMetadataTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !validTeardownSecretID(target.Secret) {
		return nil, errEscrowSinks
	}
	creds, err := r.identityCredentials(ctx, target.Identity)
	if err != nil {
		return nil, errEscrowSinks
	}
	defer r.closeIdle()
	if _, err = r.readWithCredentials(ctx, target.Identity, creds); err != nil {
		return nil, errEscrowSinks
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleEscrowSecretMetadataHTTP{base: r.base, target: target}
	hc, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{target.Identity.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return nil, errEscrowSinks
	}
	hc.Timeout = 30 * time.Second
	hc.CheckRedirect = noGoogleIdentityRedirect
	client, err := secretmanager.NewRESTClient(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://secretmanager.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, errEscrowSinks
	}
	defer func() { _ = client.Close() }()
	metadata, err := client.GetSecret(ctx, &secretmanagerpb.GetSecretRequest{Name: target.resource()}, gax.WithTimeout(30*time.Second), gax.WithRetry(func() gax.Retryer { return nil }))
	if err != nil || metadata == nil || ctx.Err() != nil || len(transport.raw) == 0 {
		return nil, errEscrowSinks
	}
	// Never hash protobuf serialization: preserve the SDK-compatible metadata
	// shape for the existing exact incarnation/configuration checks.
	return bytes.Clone(transport.raw), nil
}

type googleEscrowSecretMetadataHTTP struct {
	base   http.RoundTripper
	target googleEscrowSecretMetadataTarget
	used   atomic.Bool
	raw    []byte
}

func (t *googleEscrowSecretMetadataHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || !iamProjectIDPattern.MatchString(t.target.Identity.Project) || !validTeardownSecretID(t.target.Secret) || req.Method != http.MethodGet || req.URL.Scheme != "https" || req.URL.Host != "secretmanager.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/v1/"+t.target.resource() || (req.Host != "" && req.Host != req.URL.Host) || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" || req.Header.Get("Range") != "" || req.Header.Get("X-HTTP-Method-Override") != "" || req.Context().Err() != nil {
		return nil, errEscrowSinks
	}
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || len(q) != 1 || len(q["$alt"]) != 1 || q.Get("$alt") != "json;enum-encoding=int" || t.used.Swap(true) {
		return nil, errEscrowSinks
	}
	res, err := t.base.RoundTrip(req)
	if err != nil || res == nil || res.Body == nil {
		if res != nil && res.Body != nil {
			_ = res.Body.Close()
		}
		return nil, errEscrowSinks
	}
	raw, readErr := io.ReadAll(io.LimitReader(res.Body, readStdoutLimit+1))
	closeErr := res.Body.Close()
	if readErr != nil || closeErr != nil || int64(len(raw)) > readStdoutLimit || req.Context().Err() != nil || res.StatusCode != http.StatusOK {
		return nil, errEscrowSinks
	}
	if !utf8.Valid(raw) || !teardownObjectsValidSurrogates(raw) {
		return nil, errEscrowSinks
	}
	// The committed pure JSON normalizer preserves SDK omission and repeated
	// field rules. Full metadata is fetched: unsupported configuration must not
	// disappear through a field mask or the protobuf decoder's DiscardUnknown.
	normalized, err := googleTeardownSecretJSON(raw)
	if err != nil || !backupAuditExactJSON(normalized, "name createTime etag labels managed-by environment purpose replication userManaged replicas location") {
		return nil, errEscrowSinks
	}
	t.raw = normalized
	res.Body = io.NopCloser(bytes.NewReader(normalized))
	return res, nil
}
