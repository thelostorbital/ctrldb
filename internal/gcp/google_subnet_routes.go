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
	"regexp"
	"strings"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	compute "cloud.google.com/go/compute/apiv1"
	"cloud.google.com/go/compute/apiv1/computepb"
	"github.com/googleapis/gax-go/v2"
	"google.golang.org/api/option"
)

const googleSubnetRoutesProjection = "items(id,name,selfLink,network,creationTimestamp,destRange,nextHopGateway,nextHopNetwork,priority,tags),nextPageToken,warning(code)"

func googleSubnetRoutesFailure() error {
	return &ReadError{kind: ReadFailureSchema, source: "subnet route inventory"}
}

// Retain the existing ReadError contract while allowing NetworkClient to
// distinguish a failed provider read from successfully read, invalid evidence.
type googleSubnetRoutesProcessError struct{ error }

func (e *googleSubnetRoutesProcessError) Unwrap() error { return e.error }

func (c *ReadClient) readSubnetRoutes(ctx context.Context, common commandContext, network string) ([]byte, error) {
	target := googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}
	if c == nil || ctx == nil || ctx.Err() != nil || !accountPattern.MatchString(target.Account) || !iamProjectIDPattern.MatchString(target.Project) || !validNetworkID(target.ProjectNumber) || !validGoogleSubnetRouteNetwork(target.Project, network) || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, googleSubnetRoutesFailure()
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
	defer cancel()
	if c.googleIdentity == nil {
		return c.run(bounded, "subnet route inventory", globalArguments(common, "compute", "routes", "list", "--filter=network=https://www.googleapis.com/compute/v1/"+network, subnetRoutesFormat))
	}
	return c.googleIdentity.subnetRoutes(bounded, target, network)
}

func (r *googleIdentityReader) subnetRoutes(ctx context.Context, target googleIdentityTarget, network string) ([]byte, error) {
	return r.projectRoutes(ctx, target, network, false)
}

// The two existing route consumers have different closed field projections.
// Keep their transport identical without widening either evidence schema.
func (r *googleIdentityReader) projectRoutes(ctx context.Context, target googleIdentityTarget, network string, networkProjection bool) ([]byte, error) {
	return r.selectedProjectRoutes(ctx, target, network, networkProjection, "")
}

// A numeric selector reads the original subnet route; the domain still verifies
// its complete creation evidence. It cannot be combined with the network mask.
func (r *googleIdentityReader) selectedProjectRoutes(ctx context.Context, target googleIdentityTarget, network string, networkProjection bool, routeID string) ([]byte, error) {
	if routeID != "" && (networkProjection || !validNetworkID(routeID)) {
		return nil, googleSubnetRoutesFailure()
	}
	if !validGoogleSubnetRouteNetwork(target.Project, network) {
		return nil, googleSubnetRoutesFailure()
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
	transport := &googleSubnetRoutesHTTP{base: r.base, project: identity.Project, network: network, networkProjection: networkProjection, routeID: routeID}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, googleSubnetRoutesFailure()
	}
	httpClient.Transport = googleReadContextHTTP{ctx: ctx, base: httpClient.Transport}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := compute.NewRoutesRESTClient(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, googleSubnetRoutesFailure()
	}
	defer func() { _ = client.Close() }()
	// The filter is fixed by the typed target or original numeric ID. No partial-success
	// opt-in or default retry; all pages share the original caller deadline.
	filter := transport.filter()
	pages := client.List(ctx, &computepb.ListRoutesRequest{Project: identity.Project, Filter: &filter}, gax.WithRetry(func() gax.Retryer { return nil }))
	seenTokens := map[string]bool{"": true}
	seenRoutes := map[string]bool{}
	seenIDs := map[string]bool{}
	values := make([]networkRouteWire, 0)
	token := ""
	for {
		transport.receivedEvidence = false
		_, next, err := pages.InternalFetch(500, token)
		if err != nil || ctx.Err() != nil {
			if !transport.receivedEvidence || ctx.Err() != nil {
				return nil, &googleSubnetRoutesProcessError{googleSubnetRoutesFailure()}
			}
			return nil, googleSubnetRoutesFailure()
		}
		for _, value := range transport.page {
			if !validNetworkID(value.ID) || !networkNamePattern.MatchString(value.Name) || !computeSelfLinkMatches(value.Network, network) || seenRoutes[value.Name] || seenIDs[value.ID] {
				return nil, googleSubnetRoutesFailure()
			}
			seenRoutes[value.Name], seenIDs[value.ID] = true, true
			// gcloud omits an empty repeated tags field. The existing domain
			// decoder therefore observes nil, not an allocated empty slice.
			if len(value.Tags) == 0 {
				value.Tags = nil
			}
			values = append(values, value)
		}
		if next == "" {
			break
		}
		if seenTokens[next] {
			return nil, googleSubnetRoutesFailure()
		}
		seenTokens[next] = true
		token = next
	}
	raw, err := json.MarshalIndent(values, "", "  ")
	raw = append(raw, '\n')
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, googleSubnetRoutesFailure()
	}
	return raw, nil
}

// Preserve the installed gcloud filter rewrite, including word-boundary
// matching. Exact equality would hide extra routes the domain parser rejects.
func googleSubnetRoutesFilter(network string) string {
	escaped := strings.ReplaceAll(regexp.QuoteMeta("https://www.googleapis.com/compute/v1/"+network), "-", `\-`)
	return `network eq ".*\b` + escaped + `\b.*"`
}

func validGoogleSubnetRouteNetwork(project, network string) bool {
	prefix := "projects/" + project + "/global/networks/"
	name := strings.TrimPrefix(network, prefix)
	return iamProjectIDPattern.MatchString(project) && network == prefix+name && networkNamePattern.MatchString(name)
}

// Buffer and validate the exact projection before the generated protobuf
// decoder can discard unknown fields or normalize missing/ambiguous data.
// The byte allowance is shared across every page of one observation.
type googleSubnetRoutesHTTP struct {
	base              http.RoundTripper
	project           string
	network           string
	page              []networkRouteWire
	bytes             int64
	receivedEvidence  bool
	networkProjection bool
	routeID           string
}

func (t *googleSubnetRoutesHTTP) filter() string {
	if t.routeID != "" {
		return "id eq " + t.routeID
	}
	return googleSubnetRoutesFilter(t.network)
}

func (t *googleSubnetRoutesHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	invalid := errors.New("Google route inventory transport rejected")
	if request == nil || request.URL == nil || request.URL.Scheme != "https" || request.URL.Host != "compute.googleapis.com" || request.URL.User != nil || request.URL.Fragment != "" ||
		request.URL.EscapedPath() != "/compute/v1/projects/"+t.project+"/global/routes" || request.Method != http.MethodGet || (request.Host != "" && request.Host != request.URL.Host) || request.Context().Err() != nil || (request.Body != nil && request.Body != http.NoBody) || request.Header.Get("If-None-Match") != "" {
		return nil, invalid
	}
	query := request.URL.Query()
	if query.Get("maxResults") != "500" || query.Get("filter") != t.filter() || (t.routeID != "" && (t.networkProjection || !validNetworkID(t.routeID))) {
		return nil, invalid
	}
	for key, values := range query {
		if len(values) != 1 || (key != "maxResults" && key != "pageToken" && key != "filter") {
			return nil, invalid
		}
	}
	projected := request.Clone(request.Context())
	query.Set("fields", googleSubnetRoutesProjection)
	if t.networkProjection {
		query.Set("fields", googleNetworkRoutesProjection)
	}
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
		// Only a bounded successful provider response can be invalid evidence.
		// Authentication or transport failures before this point remain failed
		// reads, including failures before the base transport was invoked.
		t.receivedEvidence = true
		var page struct {
			Items         json.RawMessage `json:"items"`
			NextPageToken string          `json:"nextPageToken"`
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
		t.page = nil
		if len(page.Items) > 0 && decodeSubnetRouteInventory(page.Items, &t.page) != nil {
			return nil, invalid
		}
		if t.networkProjection && len(page.Items) > 0 {
			var items []map[string]json.RawMessage
			if json.Unmarshal(page.Items, &items) != nil {
				return nil, invalid
			}
			for _, item := range items {
				if _, exists := item["nextHopNetwork"]; exists {
					return nil, invalid
				}
			}
		}
		if page.Warning != nil && (page.Warning.Code != "NO_RESULTS_ON_PAGE" || len(t.page) != 0) {
			return nil, invalid
		}
		if warning, ok := fields["warning"]; ok {
			var keys map[string]json.RawMessage
			if json.Unmarshal(warning, &keys) != nil || len(keys) != 1 || keys["code"] == nil {
				return nil, invalid
			}
		}
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
