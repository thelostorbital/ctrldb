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
	secretmanager "cloud.google.com/go/secretmanager/apiv1"
	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"github.com/googleapis/gax-go/v2"
	"github.com/thelostorbital/ctrldb/internal/runner"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"
)

const googleSecretsProjection = "secrets(name),nextPageToken"

func googleSecretsFailure() error {
	return &ReadError{kind: ReadFailureSchema, source: schemaSecrets}
}

func (c *ReadClient) googleSecrets(ctx context.Context, common commandContext) ([]byte, error) {
	if c == nil || ctx == nil || ctx.Err() != nil || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, googleSecretsFailure()
	}
	target := googleIdentityTarget{common.account, common.project, common.projectNumber}
	result, err := c.reusedRead(ctx, "google-secrets", target, []string{"escrow"}, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.secrets(bounded, target)
		return runner.Result{Stdout: raw}, err
	})
	return result.Stdout, err
}

func (r *googleIdentityReader) secrets(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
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
	transport := &googleSecretsHTTP{base: r.base, target: target, seenTokens: map[string]bool{}}
	client, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{identity.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return nil, googleSecretsFailure()
	}
	client.Transport = googleReadContextHTTP{ctx: ctx, base: client.Transport}
	client.Timeout = 30 * time.Second
	client.CheckRedirect = noGoogleIdentityRedirect
	api, err := secretmanager.NewRESTClient(ctx, option.WithHTTPClient(client), option.WithEndpoint("https://secretmanager.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, googleSecretsFailure()
	}
	defer func() { _ = api.Close() }()
	// Preserve the SDK page size, global parent and unfiltered name-only list.
	// Next uses the supported iterator interface; no SDK retries are enabled.
	pages := api.ListSecrets(ctx, &secretmanagerpb.ListSecretsRequest{Parent: "projects/" + identity.Project, PageSize: 100}, gax.WithRetry(func() gax.Retryer { return nil }))
	rows := make([]secretWire, 0)
	seen := map[string]bool{}
	for {
		item, err := pages.Next()
		if err == iterator.Done {
			break
		}
		if err != nil || item == nil || ctx.Err() != nil {
			if transport.disabled && ctx.Err() == nil {
				return nil, &ReadError{kind: ReadFailureSchema, source: schemaSecrets, processReason: secretManagerDisabled}
			}
			return nil, googleSecretsFailure()
		}
		value := secretWire{Name: item.GetName()}
		raw, _ := json.Marshal([]secretWire{value})
		resources, err := parseSecrets(raw, commandContext{project: identity.Project, projectNumber: identity.ProjectNumber})
		if err != nil || len(resources) != 1 || seen[resources[0].Name] {
			return nil, googleSecretsFailure()
		}
		seen[resources[0].Name] = true
		rows = append(rows, value)
	}
	raw, err := json.Marshal(rows)
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, googleSecretsFailure()
	}
	return raw, nil
}

type googleSecretsHTTP struct {
	base       http.RoundTripper
	target     googleIdentityTarget
	token      string
	bytes      int64
	seenTokens map[string]bool
	disabled   bool
}

// Planning reads existing secrets before apply can enable any service.
const secretManagerDisabled = "the Secret Manager API is off in this project; run: gcloud services enable secretmanager.googleapis.com --project=PROJECT_ID"

func (t *googleSecretsHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google secret list transport rejected")
	if req == nil || req.URL == nil || !iamProjectIDPattern.MatchString(t.target.Project) || req.URL.Scheme != "https" || req.URL.Host != "secretmanager.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/v1/projects/"+t.target.Project+"/secrets" || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" {
		return nil, invalid
	}
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || q.Get("$alt") != "json;enum-encoding=int" || q.Get("pageSize") != "100" || q.Get("pageToken") != t.token || t.seenTokens[t.token] {
		return nil, invalid
	}
	for k, v := range q {
		if len(v) != 1 || (k != "$alt" && k != "pageSize" && k != "pageToken") {
			return nil, invalid
		}
	}
	if t.seenTokens == nil {
		t.seenTokens = map[string]bool{}
	}
	t.seenTokens[t.token] = true
	projected := req.Clone(req.Context())
	q.Set("fields", googleSecretsProjection)
	projected.URL.RawQuery = q.Encode()
	response, err := t.base.RoundTrip(projected)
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
	t.disabled = response.StatusCode == http.StatusForbidden && bytes.Contains(raw, []byte(`"SERVICE_DISABLED"`))
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		var page struct {
			Secrets       []json.RawMessage `json:"secrets"`
			NextPageToken string            `json:"nextPageToken"`
		}
		var fields map[string]json.RawMessage
		if decodeVersionJSON(raw, &page) != nil || json.Unmarshal(raw, &fields) != nil || fields == nil {
			return nil, invalid
		}
		for k, v := range fields {
			if (k != "secrets" && k != "nextPageToken") || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
				return nil, invalid
			}
		}
		for _, row := range page.Secrets {
			var value secretWire
			var fields map[string]json.RawMessage
			if decodeVersionJSON(row, &value) != nil || json.Unmarshal(row, &fields) != nil || fields == nil {
				return nil, invalid
			}
			for k, v := range fields {
				if k != "name" || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
					return nil, invalid
				}
			}
		}
		t.token = page.NextPageToken
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
