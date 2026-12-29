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

const googleNetworkSubnetDependenciesProjection = "items/*(subnetworks(id),warning(code)),nextPageToken,warning(code),unreachables"

func googleNetworkSubnetDependenciesFailure() error {
	return &ReadError{kind: ReadFailureSchema, source: "network subnet dependencies"}
}

func (r *googleIdentityReader) networkSubnetDependencies(ctx context.Context, target googleIdentityTarget, network string) ([]byte, error) {
	if !validGoogleSubnetRouteNetwork(target.Project, network) {
		return nil, googleNetworkSubnetDependenciesFailure()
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
	transport := &googleNetworkSubnetDependenciesHTTP{base: r.base, project: identity.Project, network: network}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, googleNetworkSubnetDependenciesFailure()
	}
	httpClient.Transport = googleReadContextHTTP{ctx: ctx, base: httpClient.Transport}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := compute.NewSubnetworksRESTClient(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, googleNetworkSubnetDependenciesFailure()
	}
	defer func() { _ = client.Close() }()
	// Preserve the SDK network filter and require complete project-wide evidence.
	filter := googleSubnetRoutesFilter(network)
	pages := client.AggregatedList(ctx, &computepb.AggregatedListSubnetworksRequest{Project: identity.Project, Filter: &filter}, gax.WithRetry(func() gax.Retryer { return nil }))
	seenTokens := map[string]bool{"": true}
	values := make([]json.RawMessage, 0)
	token := ""
	for {
		transport.receivedEvidence = false
		_, next, err := pages.InternalFetch(500, token)
		if err != nil || ctx.Err() != nil {
			if !transport.receivedEvidence || ctx.Err() != nil {
				return nil, &googleNetworkSubnetDependenciesProcessError{googleNetworkSubnetDependenciesFailure()}
			}
			return nil, googleNetworkSubnetDependenciesFailure()
		}
		// Every returned row blocks deletion, including an omitted or zero ID.
		values = append(values, transport.items...)

		if next == "" {
			break
		}
		if seenTokens[next] {
			return nil, googleNetworkSubnetDependenciesFailure()
		}
		seenTokens[next] = true
		token = next
	}
	raw, err := json.MarshalIndent(values, "", "  ")
	raw = append(raw, '\n')
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, googleNetworkSubnetDependenciesFailure()
	}
	return raw, nil
}

type googleNetworkSubnetDependenciesProcessError struct{ error }

func (e *googleNetworkSubnetDependenciesProcessError) Unwrap() error { return e.error }

type googleNetworkSubnetDependenciesScope struct {
	Subnetworks []json.RawMessage    `json:"subnetworks"`
	Warning     *googleSubnetWarning `json:"warning"`
}
type googleNetworkSubnetDependenciesPage struct {
	Items         map[string]*googleNetworkSubnetDependenciesScope `json:"items"`
	NextPageToken string                                           `json:"nextPageToken"`
	Warning       *googleSubnetWarning                             `json:"warning"`
	Unreachables  []string                                         `json:"unreachables"`
}

func parseGoogleNetworkSubnetDependencies(raw []byte) ([]json.RawMessage, bool) {
	var page googleNetworkSubnetDependenciesPage
	var tree map[string]any
	if decodeNetworkProviderJSON(raw, &page) != nil || len(page.Unreachables) != 0 || json.Unmarshal(raw, &tree) != nil || tree == nil || !validGoogleNetworkSubnetDependenciesKeys(tree) {
		return nil, false
	}
	values := make([]json.RawMessage, 0)
	for scope, group := range page.Items {
		region := strings.TrimPrefix(scope, "regions/")
		if scope != "regions/"+region || !networkRegionPattern.MatchString(region) || group == nil || (group.Warning != nil && (group.Warning.Code != "NO_RESULTS_ON_PAGE" || len(group.Subnetworks) != 0)) {
			return nil, false
		}
		for _, row := range group.Subnetworks {
			var fields map[string]json.RawMessage
			if json.Unmarshal(row, &fields) != nil || fields == nil {
				return nil, false
			}
			for key := range fields {
				if key != "id" {
					return nil, false
				}
			}
			values = append(values, row)
		}
	}
	return values, page.Warning == nil || (page.Warning.Code == "NO_RESULTS_ON_PAGE" && len(values) == 0)
}

func validGoogleNetworkSubnetDependenciesKeys(value any) bool {
	if value == nil {
		return false
	}
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			switch key {
			case "items", "nextPageToken", "warning", "unreachables", "subnetworks", "id", "code":
			default:
				region := strings.TrimPrefix(key, "regions/")
				if key != "regions/"+region || !networkRegionPattern.MatchString(region) {
					return false
				}
			}
			if !validGoogleNetworkSubnetDependenciesKeys(child) {
				return false
			}
		}
	case []any:
		for _, child := range v {
			if !validGoogleNetworkSubnetDependenciesKeys(child) {
				return false
			}
		}
	}
	return true
}

// Buffer and validate the exact projection before the generated protobuf
// decoder can discard unknown fields or normalize missing/ambiguous data.
// The byte allowance is shared across every page of one observation.
type googleNetworkSubnetDependenciesHTTP struct {
	base             http.RoundTripper
	project          string
	bytes            int64
	network          string
	items            []json.RawMessage
	receivedEvidence bool
}

func (t *googleNetworkSubnetDependenciesHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	invalid := errors.New("google subnet inventory transport rejected")
	if request == nil || request.URL == nil || request.URL.Scheme != "https" || request.URL.Host != "compute.googleapis.com" || request.URL.User != nil || request.URL.Fragment != "" ||
		request.URL.EscapedPath() != "/compute/v1/projects/"+t.project+"/aggregated/subnetworks" || request.Method != http.MethodGet || (request.Host != "" && request.Host != request.URL.Host) || request.Context().Err() != nil || (request.Body != nil && request.Body != http.NoBody) || request.Header.Get("If-None-Match") != "" {
		return nil, invalid
	}
	query := request.URL.Query()
	if query.Get("maxResults") != "500" || query.Get("filter") != googleSubnetRoutesFilter(t.network) {
		return nil, invalid
	}
	for key, values := range query {
		if len(values) != 1 || (key != "maxResults" && key != "pageToken" && key != "filter") {
			return nil, invalid
		}
	}
	projected := request.Clone(request.Context())
	query.Set("fields", googleNetworkSubnetDependenciesProjection)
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
		items, ok := parseGoogleNetworkSubnetDependencies(raw)
		if !ok {
			return nil, invalid
		}
		t.items = items
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
