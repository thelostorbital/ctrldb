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

const googleDisksProjection = "items/*(disks(name,zone,region,selfLink),warning(code)),nextPageToken,warning(code),unreachables"

func googleDisksFailure() error {
	return &ReadError{kind: ReadFailureSchema, source: schemaDisks}
}

func (c *ReadClient) googleDisks(ctx context.Context, common commandContext) ([]byte, error) {
	if c.googleIdentity == nil {
		return c.run(ctx, schemaDisks, globalArguments(common, "compute", "disks", "list", "--format=json(name,zone,region,selfLink)"))
	}
	if ctx == nil || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, googleDisksFailure()
	}
	target := googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}
	result, err := c.reusedReadFor(ctx, "google-disks", target, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.disks(bounded, target)
		return runner.Result{Stdout: raw}, err
	})
	return result.Stdout, err
}

func (r *googleIdentityReader) disks(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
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
	transport := &googleDisksHTTP{base: r.base, project: identity.Project}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, googleDisksFailure()
	}
	httpClient.Transport = googleReadContextHTTP{ctx: ctx, base: httpClient.Transport}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := compute.NewDisksRESTClient(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, googleDisksFailure()
	}
	defer func() { _ = client.Close() }()
	// No filter, partial-success opt-in, default retry, or new timeout. Every
	// page belongs to the same verified project and caller-bounded operation.
	includeAllScopes := true
	pages := client.AggregatedList(ctx, &computepb.AggregatedListDisksRequest{Project: identity.Project, IncludeAllScopes: &includeAllScopes}, gax.WithRetry(func() gax.Retryer { return nil }))
	seenTokens := map[string]bool{"": true}
	seenDisks := map[string]bool{}
	values := make([]namedEitherWire, 0)
	token := ""
	for {
		items, next, err := pages.InternalFetch(500, token)
		if err != nil || ctx.Err() != nil {
			return nil, googleDisksFailure()
		}
		for _, scope := range items {
			if scope.Value == nil {
				return nil, googleDisksFailure()
			}
			for _, item := range scope.Value.GetDisks() {
				if item == nil {
					return nil, googleDisksFailure()
				}
				value := namedEitherWire{Name: item.GetName(), Zone: item.GetZone(), Region: item.GetRegion(), SelfLink: item.GetSelfLink()}
				key := scope.Key + "/" + value.Name
				if seenDisks[key] || !validGoogleDisk(value, identity.Project, scope.Key) {
					return nil, googleDisksFailure()
				}
				seenDisks[key] = true
				values = append(values, value)
			}
		}
		if next == "" {
			break
		}
		if seenTokens[next] {
			return nil, googleDisksFailure()
		}
		seenTokens[next] = true
		token = next
	}
	raw, err := json.Marshal(values)
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, googleDisksFailure()
	}
	return raw, nil
}

func validGoogleDisk(value namedEitherWire, project, scope string) bool {
	if (value.Zone == "") == (value.Region == "") {
		return false
	}
	collection, link := "zones", value.Zone
	if value.Zone == "" {
		collection, link = "regions", value.Region
	}
	location, ok := normalizeComputeLocation(link, project, collection)
	return ok && scope == collection+"/"+location && networkNamePattern.MatchString(value.Name) &&
		computeSelfLinkMatches(link, "projects/"+project+"/"+scope) &&
		computeSelfLinkMatches(value.SelfLink, "projects/"+project+"/"+scope+"/disks/"+value.Name)
}

type googleDiskWarning struct {
	Code string `json:"code"`
}
type googleDiskScope struct {
	Disks   []*namedEitherWire `json:"disks"`
	Warning *googleDiskWarning `json:"warning"`
}
type googleDiskPage struct {
	Items         map[string]*googleDiskScope `json:"items"`
	NextPageToken string                      `json:"nextPageToken"`
	Warning       *googleDiskWarning          `json:"warning"`
	Unreachables  []string                    `json:"unreachables"`
}

func validGoogleDiskPage(raw []byte, project string) bool {
	var page googleDiskPage
	if decodeVersionJSON(raw, &page) != nil || len(page.Unreachables) != 0 {
		return false
	}
	// Neither null nor aliased keys may become absent evidence when the
	// generated decoder normalizes or discards provider fields.
	var tree any
	if json.Unmarshal(raw, &tree) != nil || !googleDiskProjectionKeys(tree) {
		return false
	}
	count := 0
	for scope, group := range page.Items {
		if group == nil {
			return false
		}
		// All-scope discovery includes empty global and AI-zone scopes.
		// Only zonal or regional disks are valid resource records.
		if scope == "global" {
			if len(group.Disks) != 0 || group.Warning == nil || group.Warning.Code != "NO_RESULTS_ON_PAGE" {
				return false
			}
		} else {
			parts := strings.Split(scope, "/")
			if len(parts) != 2 || (parts[0] != "zones" && parts[0] != "regions") || !networkNamePattern.MatchString(parts[1]) {
				return false
			}
		}
		if group.Warning != nil && (group.Warning.Code != "NO_RESULTS_ON_PAGE" || len(group.Disks) != 0) {
			return false
		}
		for _, item := range group.Disks {
			if item == nil || !validGoogleDisk(*item, project, scope) {
				return false
			}
			count++
		}
	}
	return page.Warning == nil || (page.Warning.Code == "NO_RESULTS_ON_PAGE" && count == 0)
}

func googleDiskProjectionKeys(value any) bool {
	if value == nil {
		return false
	}
	switch v := value.(type) {
	case map[string]any:
		for key, field := range v {
			switch key {
			case "items", "nextPageToken", "warning", "code", "unreachables", "disks", "name", "zone", "region", "selfLink", "global":
			default:
				parts := strings.Split(key, "/")
				if len(parts) != 2 || (parts[0] != "zones" && parts[0] != "regions") || !networkNamePattern.MatchString(parts[1]) {
					return false
				}
			}
			if !googleDiskProjectionKeys(field) {
				return false
			}
		}
	case []any:
		for _, field := range v {
			if !googleDiskProjectionKeys(field) {
				return false
			}
		}
	}
	return true
}

// Buffer and validate the exact projection before the generated protobuf
// decoder can discard unknown fields or normalize missing/ambiguous data.
// The byte allowance is shared across every page of one observation.
type googleDisksHTTP struct {
	base    http.RoundTripper
	project string
	bytes   int64
}

func (t *googleDisksHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	invalid := errors.New("google disks transport rejected")
	if request == nil || request.URL == nil || request.URL.Scheme != "https" || request.URL.Host != "compute.googleapis.com" || request.URL.User != nil || request.URL.Fragment != "" ||
		request.URL.EscapedPath() != "/compute/v1/projects/"+t.project+"/aggregated/disks" || request.Method != http.MethodGet || (request.Host != "" && request.Host != request.URL.Host) || request.Context().Err() != nil {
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
	query.Set("fields", googleDisksProjection)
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
	if response.StatusCode >= 200 && response.StatusCode < 300 && !validGoogleDiskPage(raw, t.project) {
		return nil, invalid
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
