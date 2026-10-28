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
	compute "cloud.google.com/go/compute/apiv1"
	"cloud.google.com/go/compute/apiv1/computepb"
	"github.com/googleapis/gax-go/v2"
	"google.golang.org/api/option"
)

const googlePendingOperationsProjection = "items(id,name,status),nextPageToken,warning(code)"

func googlePendingOperationsFailure() error {
	return &ReadError{kind: ReadFailureSchema, source: bootstrapActivitySchema}
}

type googleOperationScope struct{ kind, location string }

func (s googleOperationScope) path() (string, bool) {
	switch s.kind {
	case "global":
		return "global", s.location == ""
	case "regions", "zones":
		return s.kind + "/" + s.location, networkNamePattern.MatchString(s.location)
	default:
		return "", false
	}
}
func (c *ReadClient) googlePendingOperations(ctx context.Context, common commandContext, scope googleOperationScope) ([]byte, error) {
	if _, ok := scope.path(); !ok {
		return nil, googlePendingOperationsFailure()
	}
	if c.googleIdentity == nil {
		flag := "--global"
		if scope.kind != "global" {
			flag = "--" + scope.kind + "=" + scope.location
		}
		return c.run(ctx, bootstrapActivitySchema, globalArguments(common, "compute", "operations", "list", flag, "--filter=status!=DONE", "--format=json(id,name,status)"))
	}
	if ctx == nil || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, googlePendingOperationsFailure()
	}
	bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
	defer cancel()
	// Activity absence must be observed anew on every invocation.
	return c.googleIdentity.pendingOperations(bounded, googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}, scope)
}

func (r *googleIdentityReader) pendingOperations(ctx context.Context, target googleIdentityTarget, scope googleOperationScope) ([]byte, error) {
	scopePath, ok := scope.path()
	if !ok {
		return nil, googlePendingOperationsFailure()
	}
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
	transport := &googlePendingOperationsHTTP{base: r.base, project: identity.Project, scopePath: scopePath}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, googlePendingOperationsFailure()
	}
	httpClient.Transport = googleReadContextHTTP{ctx: ctx, base: httpClient.Transport}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	opts := []option.ClientOption{option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger)}
	filter := "status != DONE"
	noRetry := gax.WithRetry(func() gax.Retryer { return nil })
	var pages *compute.OperationIterator
	switch scope.kind {
	case "global":
		client, err := compute.NewGlobalOperationsRESTClient(ctx, opts...)
		if err != nil {
			return nil, googlePendingOperationsFailure()
		}
		defer client.Close()
		pages = client.List(ctx, &computepb.ListGlobalOperationsRequest{Project: identity.Project, Filter: &filter}, noRetry)
	case "regions":
		client, err := compute.NewRegionOperationsRESTClient(ctx, opts...)
		if err != nil {
			return nil, googlePendingOperationsFailure()
		}
		defer client.Close()
		pages = client.List(ctx, &computepb.ListRegionOperationsRequest{Project: identity.Project, Region: scope.location, Filter: &filter}, noRetry)
	case "zones":
		client, err := compute.NewZoneOperationsRESTClient(ctx, opts...)
		if err != nil {
			return nil, googlePendingOperationsFailure()
		}
		defer client.Close()
		pages = client.List(ctx, &computepb.ListZoneOperationsRequest{Project: identity.Project, Zone: scope.location, Filter: &filter}, noRetry)
	}
	seenTokens := map[string]bool{"": true}
	values := make([]json.RawMessage, 0)
	token := ""
	for {
		items, next, err := pages.InternalFetch(500, token)
		if err != nil || ctx.Err() != nil || len(items) != len(transport.items) {
			return nil, googlePendingOperationsFailure()
		}
		// Preserve all entries, including missing fields or unexpected DONE status.
		// Canonicalize projected keys as the gcloud JSON printer does; retain exact
		// uint64 JSON strings and omitted fields instead of protobuf defaults.
		values = append(values, transport.items...)
		if next == "" {
			break
		}
		if seenTokens[next] {
			return nil, googlePendingOperationsFailure()
		}
		seenTokens[next] = true
		token = next
	}
	raw, err := json.Marshal(values)
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, googlePendingOperationsFailure()
	}
	return raw, nil
}

type googlePendingOperationsHTTP struct {
	base      http.RoundTripper
	project   string
	scopePath string
	items     []json.RawMessage
	bytes     int64
}

func (t *googlePendingOperationsHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	invalid := errors.New("Google pendingOperations transport rejected")
	if request == nil || request.URL == nil || request.URL.Scheme != "https" || request.URL.Host != "compute.googleapis.com" || request.URL.User != nil || request.URL.Fragment != "" ||
		request.URL.EscapedPath() != "/compute/v1/projects/"+t.project+"/"+t.scopePath+"/operations" || request.Method != http.MethodGet || (request.Host != "" && request.Host != request.URL.Host) || request.Context().Err() != nil {
		return nil, invalid
	}
	query := request.URL.Query()
	if query.Get("maxResults") != "500" || query.Get("filter") != "status != DONE" {
		return nil, invalid
	}
	for key, values := range query {
		if len(values) != 1 || (key != "maxResults" && key != "pageToken" && key != "filter") {
			return nil, invalid
		}
	}
	projected := request.Clone(request.Context())
	query.Set("fields", googlePendingOperationsProjection)
	projected.URL.RawQuery = query.Encode()
	response, err := t.base.RoundTrip(projected)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			response.Body.Close()
		}
		return nil, invalid
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, readStdoutLimit-t.bytes+1))
	response.Body.Close()
	t.bytes += int64(len(raw))
	if err != nil || t.bytes > readStdoutLimit || request.Context().Err() != nil {
		return nil, invalid
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		var page struct {
			Items         []json.RawMessage `json:"items"`
			NextPageToken string            `json:"nextPageToken"`
			Warning       *struct {
				Code string `json:"code"`
			} `json:"warning"`
		}
		if decodeVersionJSON(raw, &page) != nil {
			return nil, invalid
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil || fields == nil {
			return nil, invalid
		}
		for _, v := range fields {
			if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
				return nil, invalid
			}
		}
		if page.Warning != nil && (page.Warning.Code != "NO_RESULTS_ON_PAGE" || len(page.Items) != 0) {
			return nil, invalid
		}
		t.items = make([]json.RawMessage, 0, len(page.Items))
		for _, item := range page.Items {
			var fields map[string]json.RawMessage
			if decodeNetworkProviderJSON(item, &fields) != nil || fields == nil {
				return nil, invalid
			}
			for key := range fields {
				if key != "id" && key != "name" && key != "status" {
					return nil, invalid
				}
			}
			encoded, err := json.Marshal(fields)
			if err != nil {
				return nil, invalid
			}
			t.items = append(t.items, encoded)
		}
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
