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
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	"github.com/thelostorbital/ctrldb/internal/runner"
	iam "google.golang.org/api/iam/v1"
	"google.golang.org/api/option"
)

const googleServiceAccountsProjection = "accounts(email,projectId,uniqueId),nextPageToken"

func googleServiceAccountsFailure() error {
	return &ReadError{kind: ReadFailureSchema, source: schemaServiceAccounts}
}

func (c *ReadClient) serviceAccounts(ctx context.Context, common commandContext) ([]byte, error) {
	if c.googleIdentity == nil {
		return c.run(ctx, schemaServiceAccounts, globalArguments(common, "iam", "service-accounts", "list", "--format=json(email,projectId,uniqueId)"))
	}
	if ctx == nil || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, googleServiceAccountsFailure()
	}
	target := googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}
	result, err := c.reusedReadFor(ctx, "google-service-accounts", target, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.serviceAccounts(bounded, target)
		return runner.Result{Stdout: raw}, err
	})
	return result.Stdout, err
}

func (r *googleIdentityReader) serviceAccounts(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
	creds, err := r.identityCredentials(ctx, target)
	if err != nil {
		return nil, err
	}
	defer r.closeIdle()
	identity, err := r.readWithCredentials(ctx, target, creds)
	if err != nil {
		return nil, err
	}
	parent := "projects/" + identity.Project
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleServiceAccountsHTTP{base: r.base, parent: parent}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, googleServiceAccountsFailure()
	}
	httpClient.Transport = googleReadContextHTTP{ctx: ctx, base: httpClient.Transport}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := iam.NewService(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://iam.googleapis.com/"), option.WithLogger(logger))
	if err != nil {
		return nil, googleServiceAccountsFailure()
	}
	// Generated REST Do dispatches once. Traverse pages explicitly so cycles or
	// any partial failure discard the entire observation.
	seenTokens := map[string]bool{"": true}
	seenAccounts, seenIDs := map[string]bool{}, map[string]bool{}
	values := make([]serviceAccountWire, 0)
	token := ""
	for {
		page, err := client.Projects.ServiceAccounts.List(parent).PageSize(100).PageToken(token).Fields(googleServiceAccountsProjection).Context(ctx).Do()
		if err != nil || page == nil || ctx.Err() != nil {
			return nil, googleServiceAccountsFailure()
		}
		for _, item := range page.Accounts {
			if item == nil || item.ProjectId != identity.Project || item.Email == "" || item.UniqueId == "" || seenAccounts[item.Email] || seenIDs[item.UniqueId] {
				return nil, googleServiceAccountsFailure()
			}
			seenAccounts[item.Email], seenIDs[item.UniqueId] = true, true
			values = append(values, serviceAccountWire{Email: item.Email, ProjectID: item.ProjectId, UniqueID: item.UniqueId})
		}
		if page.NextPageToken == "" {
			break
		}
		if seenTokens[page.NextPageToken] {
			return nil, googleServiceAccountsFailure()
		}
		seenTokens[page.NextPageToken] = true
		token = page.NextPageToken
	}
	raw, err := json.Marshal(values)
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, googleServiceAccountsFailure()
	}
	return raw, nil
}

// This transport has only a single read capability. The documented partial
// response projection is checked before dispatch; strict wire validation
// precedes the generated client's permissive JSON decoder. Total response
// bytes across pages retain the old process output bound.
type googleServiceAccountsHTTP struct {
	base   http.RoundTripper
	parent string
	bytes  int64
}

func (t *googleServiceAccountsHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	invalid := errors.New("Google service-account transport rejected")
	if request == nil || request.URL == nil || request.URL.Scheme != "https" || request.URL.Host != "iam.googleapis.com" ||
		request.URL.User != nil || request.URL.Fragment != "" || request.URL.EscapedPath() != "/v1/"+t.parent+"/serviceAccounts" || request.Method != http.MethodGet ||
		(request.Host != "" && request.Host != request.URL.Host) || request.Context().Err() != nil {
		return nil, invalid
	}
	query := request.URL.Query()
	if query.Get("pageSize") != "100" || query.Get("fields") != googleServiceAccountsProjection || query.Get("alt") != "json" || query.Get("prettyPrint") != "false" {
		return nil, invalid
	}
	for key, values := range query {
		if len(values) != 1 || (key != "pageSize" && key != "fields" && key != "alt" && key != "prettyPrint" && key != "pageToken") {
			return nil, invalid
		}
	}
	response, err := t.base.RoundTrip(request)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			response.Body.Close()
		}
		return nil, invalid
	}
	remaining := readStdoutLimit - t.bytes
	raw, err := io.ReadAll(io.LimitReader(response.Body, remaining+1))
	_ = response.Body.Close()
	t.bytes += int64(len(raw))
	if err != nil || t.bytes > readStdoutLimit || request.Context().Err() != nil {
		return nil, invalid
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		var page struct {
			Accounts      []*serviceAccountWire `json:"accounts"`
			NextPageToken string                `json:"nextPageToken"`
		}
		if decodeVersionJSON(raw, &page) != nil {
			return nil, invalid
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil || fields == nil {
			return nil, invalid
		}
		for _, value := range fields {
			if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				return nil, invalid
			}
		}
		for _, item := range page.Accounts {
			if item == nil || "projects/"+item.ProjectID != t.parent || item.Email == "" || item.UniqueID == "" {
				return nil, invalid
			}
		}
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
