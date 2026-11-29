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
	"time"
	"unicode/utf8"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	secretmanager "cloud.google.com/go/secretmanager/apiv1"
	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"github.com/googleapis/gax-go/v2"
	"github.com/thelostorbital/ctrldb/internal/runner"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"
)

const googleEscrowVersionsProjection = "versions(name,createTime,state,etag,clientSpecifiedPayloadChecksum,replicationStatus,destroyTime,scheduledDestroyTime),nextPageToken"

type googleEscrowVersionsTarget struct {
	Identity googleIdentityTarget
	Secret   string
}

func (t googleEscrowVersionsTarget) resource() string {
	return "projects/" + t.Identity.Project + "/secrets/" + t.Secret
}

func (c *ReadClient) readEscrowVersions(ctx context.Context, common commandContext, secret string) ([]byte, error) {
	if c == nil || ctx == nil || ctx.Err() != nil || !validTeardownSecretID(secret) || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errEscrowVersions
	}
	if c.googleIdentity == nil {
		return c.run(ctx, "EscrowSecretVersions", globalArguments(common, "secrets", "versions", "list", secret, "--format="+escrowVersionsProjection))
	}
	target := googleEscrowVersionsTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, secret}
	result, err := c.reusedReadFor(ctx, "google-escrow-versions", target, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.escrowVersions(bounded, target)
		return runner.Result{Stdout: raw}, err
	})
	return result.Stdout, err
}

func (r *googleIdentityReader) escrowVersions(ctx context.Context, target googleEscrowVersionsTarget) ([]byte, error) {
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
	transport := &googleEscrowVersionsHTTP{base: r.base, target: target, seenTokens: map[string]bool{}}
	hc, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{target.Identity.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return nil, errEscrowVersions
	}
	hc.Transport = googleReadContextHTTP{ctx: ctx, base: hc.Transport}
	hc.Timeout = 30 * time.Second
	hc.CheckRedirect = noGoogleIdentityRedirect
	api, err := secretmanager.NewRESTClient(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://secretmanager.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, errEscrowVersions
	}
	defer func() { _ = api.Close() }()
	// The SDK passes pageSize=0 and no filter/limit. Preserve all pages and states.
	pages := api.ListSecretVersions(ctx, &secretmanagerpb.ListSecretVersionsRequest{Parent: target.resource()}, gax.WithRetry(func() gax.Retryer { return nil }))
	seen := map[uint64]bool{}
	for {
		item, err := pages.Next()
		if err == iterator.Done {
			break
		}
		if err != nil || item == nil || ctx.Err() != nil {
			return nil, errEscrowVersions
		}
		id, _, ok := escrowVersionIdentity(item.Name, target.resource(), target.Identity.ProjectNumber)
		if !ok || seen[id] {
			return nil, errEscrowVersions
		}
		seen[id] = true
	}
	// Keep the SDK shape, including optional false values and timestamp spelling,
	// rather than hashing protobuf serialization. Domain validation stays in the caller.
	raw, err := googleEscrowVersionListJSON(transport.rows)
	if err != nil || ctx.Err() != nil {
		return nil, errEscrowVersions
	}
	return raw, nil
}

type googleEscrowVersionsHTTP struct {
	base       http.RoundTripper
	target     googleEscrowVersionsTarget
	token      string
	bytes      int64
	seenTokens map[string]bool
	rows       []json.RawMessage
}

func (t *googleEscrowVersionsHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || !iamProjectIDPattern.MatchString(t.target.Identity.Project) || !validTeardownSecretID(t.target.Secret) || req.Method != http.MethodGet || req.URL.Scheme != "https" || req.URL.Host != "secretmanager.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/v1/"+t.target.resource()+"/versions" || (req.Host != "" && req.Host != req.URL.Host) || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" || req.Header.Get("Range") != "" || req.Header.Get("X-HTTP-Method-Override") != "" || req.Header.Get("X-Goog-User-Project") != t.target.Identity.Project || req.Context().Err() != nil {
		return nil, errEscrowVersions
	}
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || q.Get("$alt") != "json;enum-encoding=int" || q.Get("pageToken") != t.token || t.seenTokens[t.token] {
		return nil, errEscrowVersions
	}
	for key, values := range q {
		if len(values) != 1 || (key != "$alt" && key != "pageToken") {
			return nil, errEscrowVersions
		}
	}
	if t.seenTokens == nil {
		t.seenTokens = map[string]bool{}
	}
	t.seenTokens[t.token] = true
	projected := req.Clone(req.Context())
	q.Set("fields", googleEscrowVersionsProjection)
	projected.URL.RawQuery = q.Encode()
	res, err := t.base.RoundTrip(projected)
	if err != nil || res == nil || res.Body == nil {
		if res != nil && res.Body != nil {
			_ = res.Body.Close()
		}
		return nil, errEscrowVersions
	}
	raw, readErr := io.ReadAll(io.LimitReader(res.Body, readStdoutLimit-t.bytes+1))
	closeErr := res.Body.Close()
	t.bytes += int64(len(raw))
	if readErr != nil || closeErr != nil || t.bytes > readStdoutLimit || req.Context().Err() != nil || res.StatusCode != http.StatusOK || !utf8.Valid(raw) || !teardownObjectsValidSurrogates(raw) {
		return nil, errEscrowVersions
	}
	page, err := googleEscrowVersionObject(raw, "page")
	if err != nil {
		return nil, errEscrowVersions
	}
	var rows []json.RawMessage
	var token string
	if value, ok := page["versions"]; ok && json.Unmarshal(value, &rows) != nil {
		return nil, errEscrowVersions
	}
	if value, ok := page["nextPageToken"]; ok && json.Unmarshal(value, &token) != nil {
		return nil, errEscrowVersions
	}
	if token != "" && t.seenTokens[token] {
		return nil, errEscrowVersions
	}
	if t.rows == nil {
		t.rows = make([]json.RawMessage, 0)
	}
	for i, row := range rows {
		fields, err := googleEscrowVersionObject(row, "version")
		if err != nil {
			return nil, errEscrowVersions
		}
		rows[i], err = json.Marshal(fields)
		if err != nil {
			return nil, errEscrowVersions
		}
	}
	t.rows = append(t.rows, rows...)
	t.token = token
	if _, ok := page["versions"]; ok {
		page["versions"], _ = json.Marshal(rows)
	}
	normalized, err := json.Marshal(page)
	if err != nil {
		return nil, errEscrowVersions
	}
	res.Body = io.NopCloser(bytes.NewReader(normalized))
	return res, nil
}
