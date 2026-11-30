// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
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
	secretmanager "cloud.google.com/go/secretmanager/apiv1"
	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"github.com/googleapis/gax-go/v2"
	"github.com/thelostorbital/ctrldb/internal/runner"
	"google.golang.org/api/option"
)

// The legacy describe projected these version fields; the API returns the
// alias resolved to the numeric version name.
const googleSecretLatestVersionProjection = "name,createTime,state,etag,clientSpecifiedPayloadChecksum,replicationStatus,destroyTime,scheduledDestroyTime"

type googleSecretLatestVersionTarget struct {
	Identity googleIdentityTarget
	Secret   string
}

func (t googleSecretLatestVersionTarget) resource() string {
	return "projects/" + t.Identity.Project + "/secrets/" + t.Secret + "/versions/latest"
}

// readSecretLatestVersion returns the metadata (never the payload) of the
// version the latest alias resolves to, in the legacy describe shape.
func (c *ReadClient) readSecretLatestVersion(ctx context.Context, common commandContext, secret string) ([]byte, error) {
	if c == nil || ctx == nil || ctx.Err() != nil || !validTeardownSecretID(secret) || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errEscrowVersions
	}
	if c.googleIdentity == nil {
		return c.run(ctx, "application latest version metadata", globalArguments(common, "secrets", "versions", "describe", "latest", "--secret="+secret, "--format="+escrowVersionsProjection))
	}
	target := googleSecretLatestVersionTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, secret}
	result, err := c.reusedReadFor(ctx, "google-secret-latest-version", target, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.secretLatestVersion(bounded, target)
		return runner.Result{Stdout: raw}, err
	})
	return result.Stdout, err
}

func (r *googleIdentityReader) secretLatestVersion(ctx context.Context, target googleSecretLatestVersionTarget) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !validTeardownSecretID(target.Secret) {
		return nil, errEscrowVersions
	}
	creds, err := r.identityCredentials(ctx, target.Identity)
	if err != nil {
		return nil, errEscrowVersions
	}
	defer r.closeIdle()
	if _, err = r.readWithCredentials(ctx, target.Identity, creds); err != nil {
		return nil, errEscrowVersions
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleSecretLatestVersionHTTP{base: r.base, target: target}
	hc, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{target.Identity.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return nil, errEscrowVersions
	}
	hc.Timeout = 30 * time.Second
	hc.CheckRedirect = noGoogleIdentityRedirect
	client, err := secretmanager.NewRESTClient(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://secretmanager.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, errEscrowVersions
	}
	defer func() { _ = client.Close() }()
	// One generated GET, no retry. The payload is never requested.
	version, err := client.GetSecretVersion(ctx, &secretmanagerpb.GetSecretVersionRequest{Name: target.resource()}, gax.WithTimeout(30*time.Second), gax.WithRetry(func() gax.Retryer { return nil }))
	if err != nil || version == nil || ctx.Err() != nil || len(transport.raw) == 0 {
		return nil, errEscrowVersions
	}
	if _, _, ok := escrowVersionIdentity(version.GetName(), "projects/"+target.Identity.Project+"/secrets/"+target.Secret, target.Identity.ProjectNumber); !ok {
		return nil, errEscrowVersions
	}
	return bytes.Clone(transport.raw), nil
}

type googleSecretLatestVersionHTTP struct {
	base   http.RoundTripper
	target googleSecretLatestVersionTarget
	used   atomic.Bool
	raw    []byte
}

func (t *googleSecretLatestVersionHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || !iamProjectIDPattern.MatchString(t.target.Identity.Project) || !validTeardownSecretID(t.target.Secret) || req.Method != http.MethodGet || req.URL.Scheme != "https" || req.URL.Host != "secretmanager.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/v1/"+t.target.resource() || (req.Host != "" && req.Host != req.URL.Host) || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" || req.Header.Get("Range") != "" || req.Header.Get("X-HTTP-Method-Override") != "" || req.Header.Get("X-Goog-User-Project") != t.target.Identity.Project || req.Context().Err() != nil {
		return nil, errEscrowVersions
	}
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || len(q) != 1 || len(q["$alt"]) != 1 || q.Get("$alt") != "json;enum-encoding=int" || t.used.Swap(true) {
		return nil, errEscrowVersions
	}
	projected := req.Clone(req.Context())
	q.Set("fields", googleSecretLatestVersionProjection)
	projected.URL.RawQuery = q.Encode()
	res, err := t.base.RoundTrip(projected)
	if err != nil || res == nil || res.Body == nil {
		if res != nil && res.Body != nil {
			_ = res.Body.Close()
		}
		return nil, errEscrowVersions
	}
	raw, readErr := io.ReadAll(io.LimitReader(res.Body, readStdoutLimit+1))
	closeErr := res.Body.Close()
	if readErr != nil || closeErr != nil || int64(len(raw)) > readStdoutLimit || req.Context().Err() != nil || res.StatusCode != http.StatusOK || !utf8.Valid(raw) || !teardownObjectsValidSurrogates(raw) {
		return nil, errEscrowVersions
	}
	fields, err := googleEscrowVersionObject(raw, "version")
	if err != nil {
		return nil, errEscrowVersions
	}
	normalized, err := json.Marshal(fields)
	if err != nil {
		return nil, errEscrowVersions
	}
	// The same SDK-compatible printer the version listing uses.
	printed, err := legacyProjectPolicyJSON(normalized)
	if err != nil || int64(len(printed)) > readStdoutLimit {
		return nil, errEscrowVersions
	}
	t.raw = printed
	res.Body = io.NopCloser(bytes.NewReader(normalized))
	return res, nil
}
