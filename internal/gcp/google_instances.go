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

const googleInstancesProjection = "items/*(instances(name,zone,selfLink),warning(code)),nextPageToken,warning(code),unreachables"

func googleInstancesFailure() error {
	return &ReadError{kind: ReadFailureSchema, source: schemaInstances}
}

func (c *ReadClient) googleInstances(ctx context.Context, common commandContext) ([]byte, error) {
	if c.googleIdentity == nil {
		return c.run(ctx, schemaInstances, globalArguments(common, "compute", "instances", "list", "--format=json(name,zone,selfLink)"))
	}
	if ctx == nil || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, googleInstancesFailure()
	}
	target := googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}
	result, err := c.reusedReadFor(ctx, "google-instances", target, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.instances(bounded, target)
		return runner.Result{Stdout: raw}, err
	})
	return result.Stdout, err
}

func (r *googleIdentityReader) instances(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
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
	transport := &googleInstancesHTTP{base: r.base, project: identity.Project}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, googleInstancesFailure()
	}
	httpClient.Transport = googleReadContextHTTP{ctx: ctx, base: httpClient.Transport}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := compute.NewInstancesRESTClient(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, googleInstancesFailure()
	}
	defer func() { _ = client.Close() }()
	// No filter, partial-success opt-in, default retry, or new timeout. Every
	// page belongs to the same verified project and caller-bounded operation.
	pages := client.AggregatedList(ctx, &computepb.AggregatedListInstancesRequest{Project: identity.Project}, gax.WithRetry(func() gax.Retryer { return nil }))
	seenTokens := map[string]bool{"": true}
	seenInstances := map[string]bool{}
	values := make([]namedZonalWire, 0)
	token := ""
	for {
		items, next, err := pages.InternalFetch(500, token)
		if err != nil || ctx.Err() != nil {
			return nil, googleInstancesFailure()
		}
		for _, scope := range items {
			if scope.Value == nil {
				return nil, googleInstancesFailure()
			}
			for _, item := range scope.Value.GetInstances() {
				if item == nil {
					return nil, googleInstancesFailure()
				}
				value := namedZonalWire{Name: item.GetName(), Zone: item.GetZone(), SelfLink: item.GetSelfLink()}
				key := scope.Key + "/" + value.Name
				if seenInstances[key] || !validGoogleInstance(value, identity.Project, scope.Key) {
					return nil, googleInstancesFailure()
				}
				seenInstances[key] = true
				values = append(values, value)
			}
		}
		if next == "" {
			break
		}
		if seenTokens[next] {
			return nil, googleInstancesFailure()
		}
		seenTokens[next] = true
		token = next
	}
	raw, err := json.Marshal(values)
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, googleInstancesFailure()
	}
	return raw, nil
}

func validGoogleInstance(value namedZonalWire, project, scope string) bool {
	zone, ok := normalizeComputeLocation(value.Zone, project, "zones")
	if !ok || scope != "zones/"+zone || !networkNamePattern.MatchString(value.Name) ||
		!computeSelfLinkMatches(value.Zone, "projects/"+project+"/zones/"+zone) ||
		!computeSelfLinkMatches(value.SelfLink, "projects/"+project+"/zones/"+zone+"/instances/"+value.Name) {
		return false
	}
	return true
}

type googleInstanceWarning struct {
	Code string `json:"code"`
}
type googleInstanceScope struct {
	Instances []*namedZonalWire      `json:"instances"`
	Warning   *googleInstanceWarning `json:"warning"`
}
type googleInstancePage struct {
	Items         map[string]*googleInstanceScope `json:"items"`
	NextPageToken string                          `json:"nextPageToken"`
	Warning       *googleInstanceWarning          `json:"warning"`
	Unreachables  []string                        `json:"unreachables"`
}

func validGoogleInstancePage(raw []byte, project string) bool {
	var page googleInstancePage
	if decodeVersionJSON(raw, &page) != nil || len(page.Unreachables) != 0 {
		return false
	}
	// Neither null nor aliased keys may become absent evidence when the
	// generated decoder normalizes or discards provider fields.
	var tree any
	if json.Unmarshal(raw, &tree) != nil || !googleInstanceProjectionKeys(tree) {
		return false
	}
	count := 0
	for scope, group := range page.Items {
		// Aggregate results include empty AI-zone scopes with multi-character
		// suffixes. Validate the path component here; deployment location
		// support remains the responsibility of existing domain validation.
		zone := strings.TrimPrefix(scope, "zones/")
		if scope != "zones/"+zone || !networkNamePattern.MatchString(zone) || group == nil {
			return false
		}
		if group.Warning != nil && (group.Warning.Code != "NO_RESULTS_ON_PAGE" || len(group.Instances) != 0) {
			return false
		}
		for _, item := range group.Instances {
			if item == nil || !validGoogleInstance(*item, project, scope) {
				return false
			}
			count++
		}
	}
	return page.Warning == nil || (page.Warning.Code == "NO_RESULTS_ON_PAGE" && count == 0)
}

func googleInstanceProjectionKeys(value any) bool {
	if value == nil {
		return false
	}
	switch v := value.(type) {
	case map[string]any:
		for key, field := range v {
			switch key {
			case "items", "nextPageToken", "warning", "code", "unreachables", "instances", "name", "zone", "selfLink":
			default:
				zone := strings.TrimPrefix(key, "zones/")
				if key != "zones/"+zone || !networkNamePattern.MatchString(zone) {
					return false
				}
			}
			if !googleInstanceProjectionKeys(field) {
				return false
			}
		}
	case []any:
		for _, field := range v {
			if !googleInstanceProjectionKeys(field) {
				return false
			}
		}
	}
	return true
}

// Buffer and validate the exact projection before the generated protobuf
// decoder can discard unknown fields or normalize missing/ambiguous data.
// The byte allowance is shared across every page of one observation.
type googleInstancesHTTP struct {
	base    http.RoundTripper
	project string
	bytes   int64
}

func (t *googleInstancesHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	invalid := errors.New("Google instances transport rejected")
	if request == nil || request.URL == nil || request.URL.Scheme != "https" || request.URL.Host != "compute.googleapis.com" || request.URL.User != nil || request.URL.Fragment != "" ||
		request.URL.EscapedPath() != "/compute/v1/projects/"+t.project+"/aggregated/instances" || request.Method != http.MethodGet || (request.Host != "" && request.Host != request.URL.Host) || request.Context().Err() != nil {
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
	query.Set("fields", googleInstancesProjection)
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
	if response.StatusCode >= 200 && response.StatusCode < 300 && !validGoogleInstancePage(raw, t.project) {
		return nil, invalid
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
