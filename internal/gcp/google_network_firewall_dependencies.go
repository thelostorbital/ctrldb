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

const googleNetworkFirewallDependenciesProjection = "items(id),nextPageToken,warning(code)"

func googleNetworkFirewallDependenciesFailure() error {
	return &ReadError{kind: ReadFailureSchema, source: "network firewall dependencies"}
}

type googleNetworkFirewallDependenciesProcessError struct{ error }

func (e *googleNetworkFirewallDependenciesProcessError) Unwrap() error { return e.error }

type googleGlobalIDCollection string

const (
	googleGlobalNetworks  googleGlobalIDCollection = "networks"
	googleGlobalFirewalls googleGlobalIDCollection = "firewalls"
	googleGlobalRoutes    googleGlobalIDCollection = "routes"
)

type googleGlobalIDSelection struct {
	collection googleGlobalIDCollection
	network    string
	id         string
}

func (s googleGlobalIDSelection) valid(project string) bool {
	if s.collection != googleGlobalNetworks && s.collection != googleGlobalFirewalls && s.collection != googleGlobalRoutes {
		return false
	}
	if s.id != "" {
		return s.network == "" && validNetworkID(s.id)
	}
	return s.collection == googleGlobalFirewalls && validGoogleSubnetRouteNetwork(project, s.network)
}

func (s googleGlobalIDSelection) filter() string {
	if s.id != "" {
		return "id eq " + s.id
	}
	return googleSubnetRoutesFilter(s.network)
}

func (r *googleIdentityReader) networkFirewallDependencies(ctx context.Context, target googleIdentityTarget, network string) ([]byte, error) {
	return r.globalIDInventory(ctx, target, googleGlobalIDSelection{collection: googleGlobalFirewalls, network: network})
}

// These global inventories share the same bounded id-only response contract.
func (r *googleIdentityReader) globalIDInventory(ctx context.Context, target googleIdentityTarget, selection googleGlobalIDSelection) ([]byte, error) {
	if !selection.valid(target.Project) {
		return nil, googleNetworkFirewallDependenciesFailure()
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
	transport := &googleNetworkFirewallDependenciesHTTP{base: r.base, project: identity.Project, selection: selection}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, googleNetworkFirewallDependenciesFailure()
	}
	httpClient.Transport = googleReadContextHTTP{ctx: ctx, base: httpClient.Transport}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	opts := []option.ClientOption{option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger)}
	filter := selection.filter()
	noRetry := gax.WithRetry(func() gax.Retryer { return nil })
	var fetch func(int, string) (int, string, error)
	switch selection.collection {
	case googleGlobalNetworks:
		client, err := compute.NewNetworksRESTClient(ctx, opts...)
		if err != nil {
			return nil, googleNetworkFirewallDependenciesFailure()
		}
		defer func() { _ = client.Close() }()
		pages := client.List(ctx, &computepb.ListNetworksRequest{Project: identity.Project, Filter: &filter}, noRetry)
		fetch = func(size int, token string) (int, string, error) {
			items, next, err := pages.InternalFetch(size, token)
			return len(items), next, err
		}
	case googleGlobalFirewalls:
		client, err := compute.NewFirewallsRESTClient(ctx, opts...)
		if err != nil {
			return nil, googleNetworkFirewallDependenciesFailure()
		}
		defer func() { _ = client.Close() }()
		pages := client.List(ctx, &computepb.ListFirewallsRequest{Project: identity.Project, Filter: &filter}, noRetry)
		fetch = func(size int, token string) (int, string, error) {
			items, next, err := pages.InternalFetch(size, token)
			return len(items), next, err
		}
	case googleGlobalRoutes:
		client, err := compute.NewRoutesRESTClient(ctx, opts...)
		if err != nil {
			return nil, googleNetworkFirewallDependenciesFailure()
		}
		defer func() { _ = client.Close() }()
		pages := client.List(ctx, &computepb.ListRoutesRequest{Project: identity.Project, Filter: &filter}, noRetry)
		fetch = func(size int, token string) (int, string, error) {
			items, next, err := pages.InternalFetch(size, token)
			return len(items), next, err
		}
	}

	seenTokens := map[string]bool{"": true}
	values := make([]json.RawMessage, 0)
	token := ""
	for {
		transport.receivedEvidence = false
		count, next, err := fetch(500, token)
		if err != nil || ctx.Err() != nil || count != len(transport.items) {
			if !transport.receivedEvidence || ctx.Err() != nil {
				return nil, &googleNetworkFirewallDependenciesProcessError{googleNetworkFirewallDependenciesFailure()}
			}
			return nil, googleNetworkFirewallDependenciesFailure()
		}
		// Preserve every returned row as blocking cleanup, including omitted IDs.
		// Canonicalize projected keys as the gcloud JSON printer does; retain exact
		// uint64 JSON strings and omitted fields instead of protobuf defaults.
		values = append(values, transport.items...)
		if next == "" {
			break
		}
		if seenTokens[next] {
			return nil, googleNetworkFirewallDependenciesFailure()
		}
		seenTokens[next] = true
		token = next
	}
	raw, err := json.Marshal(values)
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, googleNetworkFirewallDependenciesFailure()
	}
	return raw, nil
}

type googleNetworkFirewallDependenciesHTTP struct {
	receivedEvidence bool
	base             http.RoundTripper
	project          string
	selection        googleGlobalIDSelection
	items            []json.RawMessage
	bytes            int64
}

func (t *googleNetworkFirewallDependenciesHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	invalid := errors.New("google global id inventory transport rejected")
	if request == nil || request.URL == nil || request.URL.Scheme != "https" || request.URL.Host != "compute.googleapis.com" || request.URL.User != nil || request.URL.Fragment != "" ||
		request.URL.EscapedPath() != "/compute/v1/projects/"+t.project+"/global/"+string(t.selection.collection) || request.Method != http.MethodGet || (request.Host != "" && request.Host != request.URL.Host) || request.Context().Err() != nil || (request.Body != nil && request.Body != http.NoBody) || request.Header.Get("If-None-Match") != "" {
		return nil, invalid
	}
	if !t.selection.valid(t.project) {
		return nil, invalid
	}
	query := request.URL.Query()
	if query.Get("maxResults") != "500" || query.Get("filter") != t.selection.filter() {
		return nil, invalid
	}
	for key, values := range query {
		if len(values) != 1 || (key != "maxResults" && key != "pageToken" && key != "filter") {
			return nil, invalid
		}
	}
	projected := request.Clone(request.Context())
	query.Set("fields", googleNetworkFirewallDependenciesProjection)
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
		var page struct {
			Items         []json.RawMessage `json:"items"`
			NextPageToken string            `json:"nextPageToken"`
			Warning       *struct {
				Code string `json:"code"`
			} `json:"warning"`
		}
		if decodeNetworkProviderJSON(raw, &page) != nil {
			return nil, invalid
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil || fields == nil {
			return nil, invalid
		}
		for key, v := range fields {
			if key != "items" && key != "nextPageToken" && key != "warning" {
				return nil, invalid
			}
			if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
				return nil, invalid
			}
		}
		if warning, exists := fields["warning"]; exists {
			var keys map[string]json.RawMessage
			if json.Unmarshal(warning, &keys) != nil || len(keys) != 1 || keys["code"] == nil {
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
			for key, value := range fields {
				if key != "id" || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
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
