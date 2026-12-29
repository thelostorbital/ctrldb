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

const googleForwardingDependenciesProjection = "items/*(forwardingRules(id,subnetwork),warning(code)),nextPageToken,warning(code),unreachables"

func googleForwardingDependenciesFailure() error {
	return &ReadError{kind: ReadFailureSchema, source: "subnet forwarding-rule inventory"}
}

func (r *googleIdentityReader) forwardingDependencies(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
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
	transport := &googleForwardingDependenciesHTTP{base: r.base, project: identity.Project}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, googleForwardingDependenciesFailure()
	}
	httpClient.Transport = googleReadContextHTTP{ctx: ctx, base: httpClient.Transport}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := compute.NewForwardingRulesRESTClient(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, googleForwardingDependenciesFailure()
	}
	defer func() { _ = client.Close() }()
	// Read all global and regional forwarding rules; no filters or partial success.
	includeAllScopes := true
	pages := client.AggregatedList(ctx, &computepb.AggregatedListForwardingRulesRequest{Project: identity.Project, IncludeAllScopes: &includeAllScopes}, gax.WithRetry(func() gax.Retryer { return nil }))
	seenTokens := map[string]bool{"": true}
	values := make([]json.RawMessage, 0)
	token := ""
	for {
		transport.receivedEvidence = false
		_, next, err := pages.InternalFetch(500, token)
		if err != nil || ctx.Err() != nil {
			if !transport.receivedEvidence || ctx.Err() != nil {
				return nil, &googleAddressDependenciesProcessError{googleForwardingDependenciesFailure()}
			}
			return nil, googleForwardingDependenciesFailure()
		}
		// Retain every id/subnetwork row for the unchanged domain parser.
		values = append(values, transport.items...)

		if next == "" {
			break
		}
		if seenTokens[next] {
			return nil, googleForwardingDependenciesFailure()
		}
		seenTokens[next] = true
		token = next
	}
	raw, err := json.MarshalIndent(values, "", "  ")
	raw = append(raw, '\n')
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, googleForwardingDependenciesFailure()
	}
	return raw, nil
}

type googleForwardingDependenciesHTTP struct {
	base             http.RoundTripper
	project          string
	bytes            int64
	items            []json.RawMessage
	receivedEvidence bool
}

func (t *googleForwardingDependenciesHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	invalid := errors.New("google forwarding-rule dependency transport rejected")
	if request == nil || request.URL == nil || request.URL.Scheme != "https" || request.URL.Host != "compute.googleapis.com" || request.URL.User != nil || request.URL.Fragment != "" ||
		request.URL.EscapedPath() != "/compute/v1/projects/"+t.project+"/aggregated/forwardingRules" || request.Method != http.MethodGet || (request.Host != "" && request.Host != request.URL.Host) || request.Context().Err() != nil || (request.Body != nil && request.Body != http.NoBody) || request.Header.Get("If-None-Match") != "" {
		return nil, invalid
	}
	query := request.URL.Query()
	if query.Get("maxResults") != "500" || query.Get("includeAllScopes") != "true" {
		return nil, invalid
	}
	for key, values := range query {
		if len(values) != 1 || (key != "maxResults" && key != "pageToken" && key != "includeAllScopes") {
			return nil, invalid
		}
	}
	projected := request.Clone(request.Context())
	query.Set("fields", googleForwardingDependenciesProjection)
	projected.URL.RawQuery = query.Encode()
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
	if err != nil || t.bytes > readStdoutLimit || request.Context().Err() != nil {
		return nil, invalid
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		t.receivedEvidence = true
		items, ok := parseGoogleSubnetReferenceDependencies(raw, true)
		if !ok {
			return nil, invalid
		}
		t.items = items
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
