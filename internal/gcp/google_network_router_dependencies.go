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
	"strings"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	compute "cloud.google.com/go/compute/apiv1"
	"cloud.google.com/go/compute/apiv1/computepb"
	"github.com/googleapis/gax-go/v2"
	"google.golang.org/api/option"
)

const googleSubnetRouterDependenciesProjection = "items/*(routers(id,network),warning(code)),nextPageToken,warning(code),unreachables"

const googleNetworkRouterDependenciesProjection = "items/*(routers(id),warning(code)),nextPageToken,warning(code),unreachables"

func googleNetworkRouterDependenciesFailure() error {
	return &ReadError{kind: ReadFailureSchema, source: "network router dependencies"}
}

func (r *googleIdentityReader) networkRouterDependencies(ctx context.Context, target googleIdentityTarget, network string) ([]byte, error) {
	return r.routerDependencies(ctx, target, network, false)
}

func (r *googleIdentityReader) routerDependencies(ctx context.Context, target googleIdentityTarget, network string, allRouters bool) ([]byte, error) {
	if (allRouters && network != "") || (!allRouters && !validGoogleSubnetRouteNetwork(target.Project, network)) {
		return nil, googleNetworkRouterDependenciesFailure()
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
	transport := &googleNetworkRouterDependenciesHTTP{base: r.base, project: identity.Project, network: network, allRouters: allRouters}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, googleNetworkRouterDependenciesFailure()
	}
	httpClient.Transport = googleReadContextHTTP{ctx: ctx, base: httpClient.Transport}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := compute.NewRoutersRESTClient(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, googleNetworkRouterDependenciesFailure()
	}
	defer func() { _ = client.Close() }()
	// Select the original filtered network inventory or complete subnet dependency read.
	request := &computepb.AggregatedListRoutersRequest{Project: identity.Project}
	if allRouters {
		allScopes := true
		request.IncludeAllScopes = &allScopes
	} else {
		filter := googleSubnetRoutesFilter(network)
		request.Filter = &filter
	}
	pages := client.AggregatedList(ctx, request, gax.WithRetry(func() gax.Retryer { return nil }))
	seenTokens := map[string]bool{"": true}
	values := make([]json.RawMessage, 0)
	token := ""
	for {
		transport.receivedEvidence = false
		_, next, err := pages.InternalFetch(500, token)
		if err != nil || ctx.Err() != nil {
			if !transport.receivedEvidence || ctx.Err() != nil {
				return nil, &googleNetworkRouterDependenciesProcessError{googleNetworkRouterDependenciesFailure()}
			}
			return nil, googleNetworkRouterDependenciesFailure()
		}
		// Preserve every row for the corresponding unchanged domain decision.
		values = append(values, transport.items...)

		if next == "" {
			break
		}
		if seenTokens[next] {
			return nil, googleNetworkRouterDependenciesFailure()
		}
		seenTokens[next] = true
		token = next
	}
	raw, err := json.MarshalIndent(values, "", "  ")
	raw = append(raw, '\n')
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, googleNetworkRouterDependenciesFailure()
	}
	return raw, nil
}

type googleNetworkRouterDependenciesProcessError struct{ error }

func (e *googleNetworkRouterDependenciesProcessError) Unwrap() error { return e.error }

type googleNetworkRouterDependenciesScope struct {
	Routers []json.RawMessage    `json:"routers"`
	Warning *googleSubnetWarning `json:"warning"`
}
type googleNetworkRouterDependenciesPage struct {
	Items         map[string]*googleNetworkRouterDependenciesScope `json:"items"`
	NextPageToken string                                           `json:"nextPageToken"`
	Warning       *googleSubnetWarning                             `json:"warning"`
	Unreachables  []string                                         `json:"unreachables"`
}

func parseGoogleRouterDependencies(raw []byte, allRouters bool) ([]json.RawMessage, bool) {
	var page googleNetworkRouterDependenciesPage
	var tree map[string]any
	if decodeNetworkProviderJSON(raw, &page) != nil || len(page.Unreachables) != 0 || json.Unmarshal(raw, &tree) != nil || tree == nil || !validGoogleRouterDependenciesKeys(tree, allRouters) {
		return nil, false
	}
	values := make([]json.RawMessage, 0)
	for scope, group := range page.Items {
		if allRouters && (scope == "global" || strings.HasPrefix(scope, "zones/")) {
			zone := strings.TrimPrefix(scope, "zones/")
			if (scope != "global" && !networkNamePattern.MatchString(zone)) || group == nil || len(group.Routers) != 0 || group.Warning == nil || group.Warning.Code != "NO_RESULTS_ON_PAGE" {
				return nil, false
			}
			continue
		}
		region := strings.TrimPrefix(scope, "regions/")
		if scope != "regions/"+region || !networkRegionPattern.MatchString(region) || group == nil || (group.Warning != nil && (group.Warning.Code != "NO_RESULTS_ON_PAGE" || len(group.Routers) != 0)) {
			return nil, false
		}
		for _, row := range group.Routers {
			var fields map[string]json.RawMessage
			if json.Unmarshal(row, &fields) != nil || fields == nil {
				return nil, false
			}
			for key := range fields {
				if key != "id" && (!allRouters || key != "network") {
					return nil, false
				}
			}
			if allRouters {
				var item struct {
					ID      string `json:"id"`
					Network string `json:"network"`
				}
				if decodeNetworkProviderJSON(row, &item) != nil {
					return nil, false
				}
			}
			values = append(values, row)
		}
	}
	return values, page.Warning == nil || (page.Warning.Code == "NO_RESULTS_ON_PAGE" && len(values) == 0)
}

func validGoogleRouterDependenciesKeys(value any, allRouters bool) bool {
	if value == nil {
		return false
	}
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			switch key {
			case "items", "nextPageToken", "warning", "unreachables", "routers", "id", "code":
			case "network", "global":
				if !allRouters {
					return false
				}
			default:
				if allRouters && strings.HasPrefix(key, "zones/") && networkNamePattern.MatchString(strings.TrimPrefix(key, "zones/")) {
					if !validGoogleRouterDependenciesKeys(child, allRouters) {
						return false
					}
					continue
				}
				region := strings.TrimPrefix(key, "regions/")
				if key != "regions/"+region || !networkRegionPattern.MatchString(region) {
					return false
				}
			}
			if !validGoogleRouterDependenciesKeys(child, allRouters) {
				return false
			}
		}
	case []any:
		for _, child := range v {
			if !validGoogleRouterDependenciesKeys(child, allRouters) {
				return false
			}
		}
	}
	return true
}

// Buffer and validate the exact projection before the generated protobuf
// decoder can discard unknown fields or normalize missing/ambiguous data.
// The byte allowance is shared across every page of one observation.
type googleNetworkRouterDependenciesHTTP struct {
	base             http.RoundTripper
	project          string
	bytes            int64
	network          string
	items            []json.RawMessage
	receivedEvidence bool
	allRouters       bool
}

func (t *googleNetworkRouterDependenciesHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	invalid := errors.New("google router dependency inventory transport rejected")
	if request == nil || request.URL == nil || request.URL.Scheme != "https" || request.URL.Host != "compute.googleapis.com" || request.URL.User != nil || request.URL.Fragment != "" ||
		request.URL.EscapedPath() != "/compute/v1/projects/"+t.project+"/aggregated/routers" || request.Method != http.MethodGet || (request.Host != "" && request.Host != request.URL.Host) || request.Context().Err() != nil || (request.Body != nil && request.Body != http.NoBody) || request.Header.Get("If-None-Match") != "" {
		return nil, invalid
	}
	query := request.URL.Query()
	if query.Get("maxResults") != "500" {
		return nil, invalid
	}
	scopeKey := "filter"
	if t.allRouters {
		scopeKey = "includeAllScopes"
		if t.network != "" || query.Get(scopeKey) != "true" {
			return nil, invalid
		}
	} else if query.Get(scopeKey) != googleSubnetRoutesFilter(t.network) {
		return nil, invalid
	}
	for key, values := range query {
		if len(values) != 1 || (key != "maxResults" && key != "pageToken" && key != scopeKey) {
			return nil, invalid
		}
	}
	projected := request.Clone(request.Context())
	query.Set("fields", googleNetworkRouterDependenciesProjection)
	if t.allRouters {
		query.Set("fields", googleSubnetRouterDependenciesProjection)
	}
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
		items, ok := parseGoogleRouterDependencies(raw, t.allRouters)
		if !ok {
			return nil, invalid
		}
		t.items = items
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
