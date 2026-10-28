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

const googleResourcePoliciesProjection = "items/*(resourcePolicies(name,region,selfLink),warning(code)),nextPageToken,warning(code),unreachables"

func googleResourcePoliciesFailure() error {
	return &ReadError{kind: ReadFailureSchema, source: schemaResourcePolicies}
}

func (c *ReadClient) googleResourcePolicies(ctx context.Context, common commandContext) ([]byte, error) {
	if c.googleIdentity == nil {
		return c.run(ctx, schemaResourcePolicies, globalArguments(common, "compute", "resource-policies", "list", "--format=json(name,region,selfLink)"))
	}
	if ctx == nil || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, googleResourcePoliciesFailure()
	}
	target := googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}
	result, err := c.reusedReadFor(ctx, "google-resource-policies", target, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.resourcePolicies(bounded, target)
		return runner.Result{Stdout: raw}, err
	})
	return result.Stdout, err
}

func (r *googleIdentityReader) resourcePolicies(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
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
	transport := &googleResourcePoliciesHTTP{base: r.base, project: identity.Project}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, googleResourcePoliciesFailure()
	}
	httpClient.Transport = googleReadContextHTTP{ctx: ctx, base: httpClient.Transport}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := compute.NewResourcePoliciesRESTClient(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, googleResourcePoliciesFailure()
	}
	defer client.Close()
	// No filter, partial-success opt-in, default retry, or new timeout. Every
	// page belongs to the same verified project and caller-bounded operation.
	includeAllScopes := true
	pages := client.AggregatedList(ctx, &computepb.AggregatedListResourcePoliciesRequest{Project: identity.Project, IncludeAllScopes: &includeAllScopes}, gax.WithRetry(func() gax.Retryer { return nil }))
	seenTokens := map[string]bool{"": true}
	seenResourcePolicies := map[string]bool{}
	values := make([]namedRegionalWire, 0)
	token := ""
	for {
		items, next, err := pages.InternalFetch(500, token)
		if err != nil || ctx.Err() != nil {
			return nil, googleResourcePoliciesFailure()
		}
		for _, scope := range items {
			if scope.Value == nil {
				return nil, googleResourcePoliciesFailure()
			}
			for _, item := range scope.Value.GetResourcePolicies() {
				if item == nil {
					return nil, googleResourcePoliciesFailure()
				}
				value := namedRegionalWire{Name: item.GetName(), Region: item.GetRegion(), SelfLink: item.GetSelfLink()}
				key := scope.Key + "/" + value.Name
				if seenResourcePolicies[key] || !validGoogleResourcePolicy(value, identity.Project, scope.Key) {
					return nil, googleResourcePoliciesFailure()
				}
				seenResourcePolicies[key] = true
				values = append(values, value)
			}
		}
		if next == "" {
			break
		}
		if seenTokens[next] {
			return nil, googleResourcePoliciesFailure()
		}
		seenTokens[next] = true
		token = next
	}
	raw, err := json.Marshal(values)
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, googleResourcePoliciesFailure()
	}
	return raw, nil
}

func validGoogleResourcePolicy(value namedRegionalWire, project, scope string) bool {
	if !networkNamePattern.MatchString(value.Name) {
		return false
	}
	location, ok := normalizeComputeLocation(value.Region, project, "regions")
	return ok && scope == "regions/"+location &&
		computeSelfLinkMatches(value.Region, "projects/"+project+"/"+scope) &&
		computeSelfLinkMatches(value.SelfLink, "projects/"+project+"/"+scope+"/resourcePolicies/"+value.Name)
}

type googleResourcePolicyWarning struct {
	Code string `json:"code"`
}
type googleResourcePolicyScope struct {
	ResourcePolicies []*namedRegionalWire         `json:"resourcePolicies"`
	Warning          *googleResourcePolicyWarning `json:"warning"`
}
type googleResourcePolicyPage struct {
	Items         map[string]*googleResourcePolicyScope `json:"items"`
	NextPageToken string                                `json:"nextPageToken"`
	Warning       *googleResourcePolicyWarning          `json:"warning"`
	Unreachables  []string                              `json:"unreachables"`
}

func validGoogleResourcePolicyPage(raw []byte, project string) bool {
	var page googleResourcePolicyPage
	if decodeVersionJSON(raw, &page) != nil || len(page.Unreachables) != 0 {
		return false
	}
	// Explicit null in a projected structure must not become absent evidence.
	var tree any
	if json.Unmarshal(raw, &tree) != nil || !googleResourcePolicyNonNull(tree) {
		return false
	}
	count := 0
	for scope, group := range page.Items {
		if group == nil {
			return false
		}
		if scope == "global" {
			if len(group.ResourcePolicies) != 0 || group.Warning == nil || group.Warning.Code != "NO_RESULTS_ON_PAGE" {
				return false
			}
		} else {
			parts := strings.Split(scope, "/")
			if len(parts) != 2 || (parts[0] != "regions" && parts[0] != "zones") || !networkNamePattern.MatchString(parts[1]) {
				return false
			}
			// includeAllScopes also returns empty zones. They cannot contain
			// resource policies; require affirmative empty-scope evidence.
			if parts[0] == "zones" && (len(group.ResourcePolicies) != 0 || group.Warning == nil || group.Warning.Code != "NO_RESULTS_ON_PAGE") {
				return false
			}
		}
		if group.Warning != nil && (group.Warning.Code != "NO_RESULTS_ON_PAGE" || len(group.ResourcePolicies) != 0) {
			return false
		}
		for _, item := range group.ResourcePolicies {
			if item == nil || !validGoogleResourcePolicy(*item, project, scope) {
				return false
			}
			count++
		}
	}
	return page.Warning == nil || (page.Warning.Code == "NO_RESULTS_ON_PAGE" && count == 0)
}

func googleResourcePolicyNonNull(value any) bool {
	if value == nil {
		return false
	}
	switch v := value.(type) {
	case map[string]any:
		for _, field := range v {
			if !googleResourcePolicyNonNull(field) {
				return false
			}
		}
	case []any:
		for _, field := range v {
			if !googleResourcePolicyNonNull(field) {
				return false
			}
		}
	}
	return true
}

// Buffer and validate the exact projection before the generated protobuf
// decoder can discard unknown fields or normalize missing/ambiguous data.
// The byte allowance is shared across every page of one observation.
type googleResourcePoliciesHTTP struct {
	base    http.RoundTripper
	project string
	bytes   int64
}

func (t *googleResourcePoliciesHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	invalid := errors.New("Google resource policies transport rejected")
	if request == nil || request.URL == nil || request.URL.Scheme != "https" || request.URL.Host != "compute.googleapis.com" || request.URL.User != nil || request.URL.Fragment != "" ||
		request.URL.EscapedPath() != "/compute/v1/projects/"+t.project+"/aggregated/resourcePolicies" || request.Method != http.MethodGet || (request.Host != "" && request.Host != request.URL.Host) || request.Context().Err() != nil {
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
	query.Set("fields", googleResourcePoliciesProjection)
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
	if response.StatusCode >= 200 && response.StatusCode < 300 && !validGoogleResourcePolicyPage(raw, t.project) {
		return nil, invalid
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
