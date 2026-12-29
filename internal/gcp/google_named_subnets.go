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

const googleNamedSubnetsProjection = "items(id,name,selfLink,region,network,ipCidrRange,privateIpGoogleAccess,purpose,secondaryIpRanges/ipCidrRange,stackType,enableFlowLogs),nextPageToken,warning(code)"

func googleNamedSubnetsFailure() error {
	return &ReadError{kind: ReadFailureSchema, source: "named subnet observation"}
}

type googleNamedSubnetsProcessError struct{ error }

func (e *googleNamedSubnetsProcessError) Unwrap() error { return e.error }

type googleNamedSubnetTarget struct {
	Identity googleIdentityTarget
	Name     string
	Region   string
}

func (t googleNamedSubnetTarget) valid() bool {
	return iamProjectIDPattern.MatchString(t.Identity.Project) && validNetworkID(t.Identity.ProjectNumber) && networkRegionPattern.MatchString(t.Region) && networkNamePattern.MatchString(t.Name)
}
func googleNamedSubnetsFilter(name string) string {
	escaped := strings.ReplaceAll(regexp.QuoteMeta(name), "-", `\-`)
	return `name eq ".*\b` + escaped + `\b.*"`
}
func (r *googleIdentityReader) namedSubnets(ctx context.Context, target googleNamedSubnetTarget) ([]byte, error) {
	if !target.valid() {
		return nil, googleNamedSubnetsFailure()
	}
	creds, err := r.identityCredentials(ctx, target.Identity)
	if err != nil {
		return nil, err
	}
	defer r.closeIdle()
	identity, err := r.readWithCredentials(ctx, target.Identity, creds)
	if err != nil {
		return nil, err
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleNamedSubnetsHTTP{base: r.base, project: identity.Project, region: target.Region, name: target.Name}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, googleNamedSubnetsFailure()
	}
	httpClient.Transport = googleReadContextHTTP{ctx: ctx, base: httpClient.Transport}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	opts := []option.ClientOption{option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger)}
	filter := googleNamedSubnetsFilter(target.Name)
	noRetry := gax.WithRetry(func() gax.Retryer { return nil })
	client, err := compute.NewSubnetworksRESTClient(ctx, opts...)
	if err != nil {
		return nil, googleNamedSubnetsFailure()
	}
	defer func() { _ = client.Close() }()
	pages := client.List(ctx, &computepb.ListSubnetworksRequest{Project: identity.Project, Region: target.Region, Filter: &filter}, noRetry)

	seenTokens := map[string]bool{"": true}
	values := make([]json.RawMessage, 0)
	token := ""
	for {
		transport.receivedEvidence = false
		items, next, err := pages.InternalFetch(500, token)
		if err != nil || ctx.Err() != nil || len(items) != len(transport.items) {
			if !transport.receivedEvidence || ctx.Err() != nil {
				return nil, &googleNamedSubnetsProcessError{googleNamedSubnetsFailure()}
			}
			return nil, googleNamedSubnetsFailure()
		}
		// Preserve every returned row for the unchanged domain identity/fingerprint parser.
		// Canonicalize projected keys as the gcloud JSON printer does; retain exact
		// uint64 JSON strings and omitted fields instead of protobuf defaults.
		values = append(values, transport.items...)
		if next == "" {
			break
		}
		if seenTokens[next] {
			return nil, googleNamedSubnetsFailure()
		}
		seenTokens[next] = true
		token = next
	}
	raw, err := json.Marshal(values)
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, googleNamedSubnetsFailure()
	}
	return raw, nil
}

type googleNamedSubnetsHTTP struct {
	receivedEvidence bool
	base             http.RoundTripper
	project          string
	region           string
	name             string
	items            []json.RawMessage
	bytes            int64
}

func (t *googleNamedSubnetsHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	invalid := errors.New("google named subnets transport rejected")
	if request == nil || request.URL == nil || request.URL.Scheme != "https" || request.URL.Host != "compute.googleapis.com" || request.URL.User != nil || request.URL.Fragment != "" ||
		request.URL.EscapedPath() != "/compute/v1/projects/"+t.project+"/regions/"+t.region+"/subnetworks" || request.Method != http.MethodGet || (request.Host != "" && request.Host != request.URL.Host) || request.Context().Err() != nil || (request.Body != nil && request.Body != http.NoBody) || request.Header.Get("If-None-Match") != "" {
		return nil, invalid
	}
	query := request.URL.Query()
	if query.Get("maxResults") != "500" || query.Get("filter") != googleNamedSubnetsFilter(t.name) {
		return nil, invalid
	}
	for key, values := range query {
		if len(values) != 1 || (key != "maxResults" && key != "pageToken" && key != "filter") {
			return nil, invalid
		}
	}
	projected := request.Clone(request.Context())
	query.Set("fields", googleNamedSubnetsProjection)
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
			for key := range fields {
				if key != "id" && key != "name" && key != "selfLink" && key != "region" && key != "network" && key != "ipCidrRange" && key != "privateIpGoogleAccess" && key != "purpose" && key != "secondaryIpRanges" && key != "stackType" && key != "enableFlowLogs" {
					return nil, invalid
				}
			}
			var typed subnetListWire
			if decodeNetworkProviderJSON(item, &typed) != nil || !backupAuditExactJSON(item, "id name selfLink region network ipCidrRange privateIpGoogleAccess purpose secondaryIpRanges stackType enableFlowLogs") {
				return nil, invalid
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
