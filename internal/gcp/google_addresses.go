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
	"github.com/thelostorbital/ctrldb/internal/runner"
	"google.golang.org/api/option"
)

const googleAddressesProjection = "items/*(addresses(name,region,selfLink),warning(code)),nextPageToken,warning(code),unreachables"

func googleAddressesFailure() error {
	return &ReadError{kind: ReadFailureSchema, source: schemaAddresses}
}

func (c *ReadClient) googleAddresses(ctx context.Context, common commandContext) ([]byte, error) {
	if c.googleIdentity == nil {
		return c.run(ctx, schemaAddresses, globalArguments(common, "compute", "addresses", "list", "--format=json(name,region,selfLink)"))
	}
	if ctx == nil || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, googleAddressesFailure()
	}
	target := googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}
	result, err := c.reusedReadFor(ctx, "google-addresses", target, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.addresses(bounded, target)
		return runner.Result{Stdout: raw}, err
	})
	return result.Stdout, err
}

func (r *googleIdentityReader) addresses(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
	return r.selectedAddresses(ctx, target, false)
}

func (r *googleIdentityReader) selectedAddresses(ctx context.Context, target googleIdentityTarget, dependencies bool) ([]byte, error) {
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
	transport := &googleAddressesHTTP{base: r.base, project: identity.Project, dependencies: dependencies}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, googleAddressesFailure()
	}
	httpClient.Transport = googleReadContextHTTP{ctx: ctx, base: httpClient.Transport}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := compute.NewAddressesRESTClient(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, googleAddressesFailure()
	}
	defer func() { _ = client.Close() }()
	// No filter, partial-success opt-in, default retry, or new timeout. Every
	// page belongs to the same verified project and caller-bounded operation.
	includeAllScopes := true
	pages := client.AggregatedList(ctx, &computepb.AggregatedListAddressesRequest{Project: identity.Project, IncludeAllScopes: &includeAllScopes}, gax.WithRetry(func() gax.Retryer { return nil }))
	seenTokens := map[string]bool{"": true}
	seenAddresses := map[string]bool{}
	values := make([]namedRegionalWire, 0)
	dependencyRows := make([]json.RawMessage, 0)
	token := ""
	for {
		transport.receivedEvidence = false
		items, next, err := pages.InternalFetch(500, token)
		if err != nil || ctx.Err() != nil {
			if dependencies && (!transport.receivedEvidence || ctx.Err() != nil) {
				return nil, &googleAddressDependenciesProcessError{googleAddressesFailure()}
			}
			return nil, googleAddressesFailure()
		}
		if dependencies {
			dependencyRows = append(dependencyRows, transport.rows...)
		} else {
			for _, scope := range items {
				if scope.Value == nil {
					return nil, googleAddressesFailure()
				}
				for _, item := range scope.Value.GetAddresses() {
					if item == nil {
						return nil, googleAddressesFailure()
					}
					value := namedRegionalWire{Name: item.GetName(), Region: item.GetRegion(), SelfLink: item.GetSelfLink()}
					key := scope.Key + "/" + value.Name
					if seenAddresses[key] || !validGoogleAddress(value, identity.Project, scope.Key) {
						return nil, googleAddressesFailure()
					}
					seenAddresses[key] = true
					values = append(values, value)
				}
			}
		}
		if next == "" {
			break
		}
		if seenTokens[next] {
			return nil, googleAddressesFailure()
		}
		seenTokens[next] = true
		token = next
	}
	var projection any = values
	if dependencies {
		projection = dependencyRows
	}
	raw, err := json.Marshal(projection)
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, googleAddressesFailure()
	}
	return raw, nil
}

func validGoogleAddress(value namedRegionalWire, project, scope string) bool {
	if !networkNamePattern.MatchString(value.Name) {
		return false
	}
	if value.Region == "" {
		return scope == "global" && computeSelfLinkMatches(value.SelfLink, "projects/"+project+"/global/addresses/"+value.Name)
	}
	location, ok := normalizeComputeLocation(value.Region, project, "regions")
	return ok && scope == "regions/"+location &&
		computeSelfLinkMatches(value.Region, "projects/"+project+"/"+scope) &&
		computeSelfLinkMatches(value.SelfLink, "projects/"+project+"/"+scope+"/addresses/"+value.Name)
}

type googleAddressWarning struct {
	Code string `json:"code"`
}
type googleAddressScope struct {
	Addresses []*namedRegionalWire  `json:"addresses"`
	Warning   *googleAddressWarning `json:"warning"`
}
type googleAddressPage struct {
	Items         map[string]*googleAddressScope `json:"items"`
	NextPageToken string                         `json:"nextPageToken"`
	Warning       *googleAddressWarning          `json:"warning"`
	Unreachables  []string                       `json:"unreachables"`
}

func validGoogleAddressPage(raw []byte, project string) bool {
	var page googleAddressPage
	if decodeVersionJSON(raw, &page) != nil || len(page.Unreachables) != 0 {
		return false
	}
	// Neither null nor aliased keys may become absent evidence when the
	// generated decoder normalizes or discards provider fields.
	var tree any
	if json.Unmarshal(raw, &tree) != nil || !googleAddressProjectionKeys(tree) {
		return false
	}
	count := 0
	for scope, group := range page.Items {
		if group == nil {
			return false
		}
		if scope != "global" {
			parts := strings.Split(scope, "/")
			if len(parts) != 2 || (parts[0] != "regions" && parts[0] != "zones") || !networkNamePattern.MatchString(parts[1]) {
				return false
			}
			// includeAllScopes also returns empty zones. They cannot contain
			// addresses; require affirmative empty-scope evidence.
			if parts[0] == "zones" && (len(group.Addresses) != 0 || group.Warning == nil || group.Warning.Code != "NO_RESULTS_ON_PAGE") {
				return false
			}
		}
		if group.Warning != nil && (group.Warning.Code != "NO_RESULTS_ON_PAGE" || len(group.Addresses) != 0) {
			return false
		}
		for _, item := range group.Addresses {
			if item == nil || !validGoogleAddress(*item, project, scope) {
				return false
			}
			count++
		}
	}
	return page.Warning == nil || (page.Warning.Code == "NO_RESULTS_ON_PAGE" && count == 0)
}

func googleAddressProjectionKeys(value any) bool {
	if value == nil {
		return false
	}
	switch v := value.(type) {
	case map[string]any:
		for key, field := range v {
			switch key {
			case "items", "nextPageToken", "warning", "code", "unreachables", "addresses", "name", "region", "selfLink", "global":
			default:
				parts := strings.Split(key, "/")
				if len(parts) != 2 || (parts[0] != "zones" && parts[0] != "regions") || !networkNamePattern.MatchString(parts[1]) {
					return false
				}
			}
			if !googleAddressProjectionKeys(field) {
				return false
			}
		}
	case []any:
		for _, field := range v {
			if !googleAddressProjectionKeys(field) {
				return false
			}
		}
	}
	return true
}

// Buffer and validate the exact projection before the generated protobuf
// decoder can discard unknown fields or normalize missing/ambiguous data.
// The byte allowance is shared across every page of one observation.
type googleAddressesHTTP struct {
	base             http.RoundTripper
	project          string
	bytes            int64
	dependencies     bool
	rows             []json.RawMessage
	receivedEvidence bool
}

func (t *googleAddressesHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	invalid := errors.New("google addresses transport rejected")
	if request == nil || request.URL == nil || request.URL.Scheme != "https" || request.URL.Host != "compute.googleapis.com" || request.URL.User != nil || request.URL.Fragment != "" ||
		request.URL.EscapedPath() != "/compute/v1/projects/"+t.project+"/aggregated/addresses" || request.Method != http.MethodGet || (request.Host != "" && request.Host != request.URL.Host) || request.Context().Err() != nil {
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
	query.Set("fields", googleAddressesProjection)
	if t.dependencies {
		query.Set("fields", googleSubnetAddressDependenciesProjection)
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
		if t.dependencies {
			rows, ok := parseGoogleSubnetAddressDependencies(raw)
			if !ok {
				return nil, invalid
			}
			t.rows = rows
		} else if !validGoogleAddressPage(raw, t.project) {
			return nil, invalid
		}
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
