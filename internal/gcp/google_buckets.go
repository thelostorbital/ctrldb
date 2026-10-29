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
	"github.com/thelostorbital/ctrldb/internal/runner"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	storage "google.golang.org/api/storage/v1"
)

const googleBucketsProjection = "items(name,location,generation),nextPageToken"

func googleBucketsFailure() error {
	return &ReadError{kind: ReadFailureSchema, source: schemaBuckets}
}

func (c *ReadClient) googleBuckets(ctx context.Context, common commandContext) ([]byte, error) {
	if c == nil || ctx == nil || ctx.Err() != nil || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, googleBucketsFailure()
	}
	if c.googleIdentity == nil {
		return c.run(ctx, schemaBuckets, globalArguments(common, "storage", "buckets", "list", "--format=json(name,location,generation)"))
	}
	target := googleIdentityTarget{common.account, common.project, common.projectNumber}
	result, err := c.reusedReadFor(ctx, "google-buckets", target, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.buckets(bounded, target)
		return runner.Result{Stdout: raw}, err
	})
	return result.Stdout, err
}

func (r *googleIdentityReader) buckets(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
	creds, err := r.identityCredentials(ctx, target)
	if err != nil {
		return nil, err
	}
	defer r.closeIdle()
	identity, err := r.readWithCredentials(ctx, target, creds)
	if err != nil {
		return nil, err
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleBucketsHTTP{base: r.base, project: identity.Project}
	client, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{identity.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return nil, googleBucketsFailure()
	}
	client.Timeout = 30 * time.Second
	client.CheckRedirect = noGoogleIdentityRedirect
	api, err := storage.NewService(ctx, option.WithHTTPClient(client), option.WithEndpoint("https://storage.googleapis.com/storage/v1/"), option.WithLogger(logger))
	if err != nil {
		return nil, googleBucketsFailure()
	}
	rows := make([]json.RawMessage, 0)
	seenTokens := map[string]bool{"": true}
	seenNames := map[string]bool{}
	for {
		// Unlike BucketAttrs, this supported API exposes bucket generation.
		// Do dispatches once; no SDK retries or partial-success opt-in.
		call := api.Buckets.List(identity.Project).Fields(googleapi.Field(googleBucketsProjection)).Context(ctx)
		if transport.token != "" {
			call.PageToken(transport.token)
		}
		page, err := call.Do()
		if err != nil || page == nil || ctx.Err() != nil {
			return nil, googleBucketsFailure()
		}
		for _, raw := range transport.rows {
			var value bucketWire
			if decodeVersionJSON(raw, &value) != nil || value.Name == "" || value.Location == "" || seenNames[value.Name] {
				return nil, googleBucketsFailure()
			}
			seenNames[value.Name] = true
			// Preserve missing generation as unknown; do not invent an identity
			// from metageneration or the typed client's zero value.
			rows = append(rows, raw)
		}
		if page.NextPageToken == "" {
			break
		}
		if seenTokens[page.NextPageToken] {
			return nil, googleBucketsFailure()
		}
		seenTokens[page.NextPageToken] = true
		transport.token = page.NextPageToken
	}
	raw, err := json.Marshal(rows)
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, googleBucketsFailure()
	}
	return raw, nil
}

type googleBucketsHTTP struct {
	base    http.RoundTripper
	project string
	token   string
	bytes   int64
	rows    []json.RawMessage
}

func (t *googleBucketsHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google bucket list transport rejected")
	if req == nil || req.URL == nil || !iamProjectIDPattern.MatchString(t.project) || req.URL.Scheme != "https" || req.URL.Host != "storage.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/storage/v1/b" || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" {
		return nil, invalid
	}
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || q.Get("project") != t.project || q.Get("fields") != googleBucketsProjection || q.Get("pageToken") != t.token || q.Get("alt") != "json" || q.Get("prettyPrint") != "false" {
		return nil, invalid
	}
	for k, v := range q {
		if len(v) != 1 || (k != "project" && k != "fields" && k != "pageToken" && k != "alt" && k != "prettyPrint") {
			return nil, invalid
		}
	}
	response, err := t.base.RoundTrip(req)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, invalid
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, readStdoutLimit-t.bytes+1))
	_ = response.Body.Close()
	t.bytes += int64(len(raw))
	if err != nil || t.bytes > readStdoutLimit || req.Context().Err() != nil {
		return nil, invalid
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		var page struct {
			Items         []json.RawMessage `json:"items"`
			NextPageToken string            `json:"nextPageToken"`
		}
		var fields map[string]json.RawMessage
		if decodeVersionJSON(raw, &page) != nil || json.Unmarshal(raw, &fields) != nil || fields == nil {
			return nil, invalid
		}
		for k, v := range fields {
			if (k != "items" && k != "nextPageToken") || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
				return nil, invalid
			}
		}
		for _, row := range page.Items {
			var value bucketWire
			var fields map[string]json.RawMessage
			if decodeVersionJSON(row, &value) != nil || json.Unmarshal(row, &fields) != nil || fields == nil {
				return nil, invalid
			}
			for k, v := range fields {
				if (k != "name" && k != "location" && k != "generation") || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
					return nil, invalid
				}
			}
		}
		t.rows = page.Items
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
