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

const googleFirewallWorkloadsProjection = "items/*(instances(id,networkInterfaces(network)),warning(code)),nextPageToken,warning(code),unreachables"

const googleSubnetWorkloadsProjection = "items/*(instances(id,networkInterfaces(subnetwork)),warning(code)),nextPageToken,warning(code),unreachables"

func googleFirewallWorkloadsFailure() error {
	return &ReadError{kind: ReadFailureSchema, source: "firewall workload inventory"}
}

func (r *googleIdentityReader) firewallWorkloads(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
	return r.workloadInventory(ctx, target, false)
}

// Select the existing firewall or subnet projection before dispatch.
func (r *googleIdentityReader) workloadInventory(ctx context.Context, target googleIdentityTarget, subnet bool) ([]byte, error) {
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
	transport := &googleFirewallWorkloadsHTTP{base: r.base, project: identity.Project, subnet: subnet}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, googleFirewallWorkloadsFailure()
	}
	httpClient.Transport = googleReadContextHTTP{ctx: ctx, base: httpClient.Transport}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := compute.NewInstancesRESTClient(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, googleFirewallWorkloadsFailure()
	}
	defer func() { _ = client.Close() }()
	// Read all project instances, including stopped VMs; no filters or partial success.
	pages := client.AggregatedList(ctx, &computepb.AggregatedListInstancesRequest{Project: identity.Project}, gax.WithRetry(func() gax.Retryer { return nil }))
	seenTokens := map[string]bool{"": true}
	values := make([]json.RawMessage, 0)
	token := ""
	for {
		transport.receivedEvidence = false
		_, next, err := pages.InternalFetch(500, token)
		if err != nil || ctx.Err() != nil {
			if !transport.receivedEvidence || ctx.Err() != nil {
				return nil, &googleFirewallWorkloadsProcessError{googleFirewallWorkloadsFailure()}
			}
			return nil, googleFirewallWorkloadsFailure()
		}
		// Retain complete NIC arrays and original IDs for the unchanged domain parser.
		values = append(values, transport.items...)

		if next == "" {
			break
		}
		if seenTokens[next] {
			return nil, googleFirewallWorkloadsFailure()
		}
		seenTokens[next] = true
		token = next
	}
	raw, err := json.MarshalIndent(values, "", "  ")
	raw = append(raw, '\n')
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, googleFirewallWorkloadsFailure()
	}
	return raw, nil
}

type googleFirewallWorkloadsProcessError struct{ error }

func (e *googleFirewallWorkloadsProcessError) Unwrap() error { return e.error }

type googleFirewallWorkloadsScope struct {
	Instances []json.RawMessage    `json:"instances"`
	Warning   *googleSubnetWarning `json:"warning"`
}
type googleFirewallWorkloadsPage struct {
	Items         map[string]*googleFirewallWorkloadsScope `json:"items"`
	NextPageToken string                                   `json:"nextPageToken"`
	Warning       *googleSubnetWarning                     `json:"warning"`
	Unreachables  []string                                 `json:"unreachables"`
}

func parseGoogleFirewallWorkloads(raw []byte, subnet bool) ([]json.RawMessage, bool) {
	var page googleFirewallWorkloadsPage
	var tree map[string]any
	if decodeNetworkProviderJSON(raw, &page) != nil || len(page.Unreachables) != 0 || json.Unmarshal(raw, &tree) != nil || tree == nil || !validGoogleFirewallWorkloadsKeys(tree, subnet) {
		return nil, false
	}
	values := make([]json.RawMessage, 0)
	for scope, group := range page.Items {
		zone := strings.TrimPrefix(scope, "zones/")
		if scope != "zones/"+zone || !networkNamePattern.MatchString(zone) || group == nil || (group.Warning != nil && (group.Warning.Code != "NO_RESULTS_ON_PAGE" || len(group.Instances) != 0)) {
			return nil, false
		}
		for _, row := range group.Instances {
			var item struct {
				ID         string `json:"id"`
				Interfaces []struct {
					Network    string `json:"network"`
					Subnetwork string `json:"subnetwork"`
				} `json:"networkInterfaces"`
			}
			var fields map[string]json.RawMessage
			if decodeNetworkProviderJSON(row, &item) != nil || json.Unmarshal(row, &fields) != nil || fields == nil {
				return nil, false
			}
			for key := range fields {
				if key != "id" && key != "networkInterfaces" {
					return nil, false
				}
			}
			values = append(values, row)
		}
	}
	return values, page.Warning == nil || (page.Warning.Code == "NO_RESULTS_ON_PAGE" && len(values) == 0)
}

func validGoogleFirewallWorkloadsKeys(value any, subnet bool) bool {
	if value == nil {
		return false
	}
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			switch key {
			case "items", "nextPageToken", "warning", "unreachables", "instances", "id", "code", "networkInterfaces":
			case "network", "subnetwork":
				if (key == "subnetwork") != subnet {
					return false
				}
			default:
				zone := strings.TrimPrefix(key, "zones/")
				if key != "zones/"+zone || !networkNamePattern.MatchString(zone) {
					return false
				}
			}
			if !validGoogleFirewallWorkloadsKeys(child, subnet) {
				return false
			}
		}
	case []any:
		for _, child := range v {
			if !validGoogleFirewallWorkloadsKeys(child, subnet) {
				return false
			}
		}
	}
	return true
}

// Buffer and validate the exact projection before the generated protobuf
// decoder can discard unknown fields or normalize missing/ambiguous data.
// The byte allowance is shared across every page of one observation.
type googleFirewallWorkloadsHTTP struct {
	base             http.RoundTripper
	project          string
	bytes            int64
	items            []json.RawMessage
	receivedEvidence bool
	subnet           bool
}

func (t *googleFirewallWorkloadsHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	invalid := errors.New("google firewall workload inventory transport rejected")
	if request == nil || request.URL == nil || request.URL.Scheme != "https" || request.URL.Host != "compute.googleapis.com" || request.URL.User != nil || request.URL.Fragment != "" ||
		request.URL.EscapedPath() != "/compute/v1/projects/"+t.project+"/aggregated/instances" || request.Method != http.MethodGet || (request.Host != "" && request.Host != request.URL.Host) || request.Context().Err() != nil || (request.Body != nil && request.Body != http.NoBody) || request.Header.Get("If-None-Match") != "" {
		return nil, invalid
	}
	query := request.URL.Query()
	if query.Get("maxResults") != "500" {
		return nil, invalid
	}
	for key, values := range query {
		if len(values) != 1 || (key != "maxResults" && key != "pageToken") {
			return nil, invalid
		}
	}
	projected := request.Clone(request.Context())
	query.Set("fields", googleFirewallWorkloadsProjection)
	if t.subnet {
		query.Set("fields", googleSubnetWorkloadsProjection)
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
		items, ok := parseGoogleFirewallWorkloads(raw, t.subnet)
		if !ok {
			return nil, invalid
		}
		t.items = items
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
