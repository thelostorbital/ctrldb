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

const googleRoutersProjection = "items/*(routers(name,region,nats(name),selfLink),warning(code)),nextPageToken,warning(code),unreachables"

func googleRoutersFailure() error {
	return &ReadError{kind: ReadFailureSchema, source: schemaRouters}
}

func (c *ReadClient) googleRouters(ctx context.Context, common commandContext) ([]byte, error) {
	if c.googleIdentity == nil {
		return c.run(ctx, schemaRouters, globalArguments(common, "compute", "routers", "list", "--format=json(name,region,nats[].name,selfLink)"))
	}
	if ctx == nil || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, googleRoutersFailure()
	}
	target := googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}
	result, err := c.reusedReadFor(ctx, "google-routers", target, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.routers(bounded, target)
		return runner.Result{Stdout: raw}, err
	})
	return result.Stdout, err
}

func (r *googleIdentityReader) routers(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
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
	transport := &googleRoutersHTTP{base: r.base, project: identity.Project}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, googleRoutersFailure()
	}
	httpClient.Transport = googleReadContextHTTP{ctx: ctx, base: httpClient.Transport}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := compute.NewRoutersRESTClient(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, googleRoutersFailure()
	}
	defer client.Close()
	// No filter, partial-success opt-in, default retry, or new timeout. Every
	// page belongs to the same verified project and caller-bounded operation.
	pages := client.AggregatedList(ctx, &computepb.AggregatedListRoutersRequest{Project: identity.Project}, gax.WithRetry(func() gax.Retryer { return nil }))
	seenTokens := map[string]bool{"": true}
	seenRouters := map[string]bool{}
	values := make([]routerWire, 0)
	token := ""
	for {
		items, next, err := pages.InternalFetch(500, token)
		if err != nil || ctx.Err() != nil {
			return nil, googleRoutersFailure()
		}
		for _, scope := range items {
			if scope.Value == nil {
				return nil, googleRoutersFailure()
			}
			for _, item := range scope.Value.GetRouters() {
				if item == nil {
					return nil, googleRoutersFailure()
				}
				value := routerWire{Name: item.GetName(), Region: item.GetRegion(), SelfLink: item.GetSelfLink()}
				for _, nat := range item.GetNats() {
					if nat == nil {
						return nil, googleRoutersFailure()
					}
					value.NATs = append(value.NATs, struct {
						Name string `json:"name"`
					}{nat.GetName()})
				}
				key := scope.Key + "/" + value.Name
				if seenRouters[key] || !validGoogleRouter(value, identity.Project, scope.Key) {
					return nil, googleRoutersFailure()
				}
				seenRouters[key] = true
				values = append(values, value)
			}
		}
		if next == "" {
			break
		}
		if seenTokens[next] {
			return nil, googleRoutersFailure()
		}
		seenTokens[next] = true
		token = next
	}
	raw, err := json.Marshal(values)
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, googleRoutersFailure()
	}
	return raw, nil
}

func validGoogleRouter(value routerWire, project, scope string) bool {
	region, ok := normalizeComputeLocation(value.Region, project, "regions")
	if !ok || scope != "regions/"+region || !networkNamePattern.MatchString(value.Name) ||
		!computeSelfLinkMatches(value.Region, "projects/"+project+"/regions/"+region) ||
		!computeSelfLinkMatches(value.SelfLink, "projects/"+project+"/regions/"+region+"/routers/"+value.Name) {
		return false
	}
	seen := map[string]bool{}
	for _, nat := range value.NATs {
		if !networkNamePattern.MatchString(nat.Name) || seen[nat.Name] {
			return false
		}
		seen[nat.Name] = true
	}
	return true
}

type googleRouterWarning struct {
	Code string `json:"code"`
}
type googleRouterScope struct {
	Routers []*routerWire        `json:"routers"`
	Warning *googleRouterWarning `json:"warning"`
}
type googleRouterPage struct {
	Items         map[string]*googleRouterScope `json:"items"`
	NextPageToken string                        `json:"nextPageToken"`
	Warning       *googleRouterWarning          `json:"warning"`
	Unreachables  []string                      `json:"unreachables"`
}

func validGoogleRouterPage(raw []byte, project string) bool {
	var page googleRouterPage
	if decodeVersionJSON(raw, &page) != nil || len(page.Unreachables) != 0 {
		return false
	}
	// Neither null nor case-mismatched fields may become absent evidence when
	// the generated decoder normalizes or discards provider fields.
	var tree any
	if json.Unmarshal(raw, &tree) != nil || !googleRouterProjectionKeys(tree) {
		return false
	}
	count := 0
	for scope, group := range page.Items {
		region := strings.TrimPrefix(scope, "regions/")
		if scope != "regions/"+region || !networkRegionPattern.MatchString(region) || group == nil {
			return false
		}
		if group.Warning != nil && (group.Warning.Code != "NO_RESULTS_ON_PAGE" || len(group.Routers) != 0) {
			return false
		}
		for _, item := range group.Routers {
			if item == nil || !validGoogleRouter(*item, project, scope) {
				return false
			}
			count++
		}
	}
	return page.Warning == nil || (page.Warning.Code == "NO_RESULTS_ON_PAGE" && count == 0)
}

func googleRouterProjectionKeys(value any) bool {
	if value == nil {
		return false
	}
	switch v := value.(type) {
	case map[string]any:
		for key, field := range v {
			switch key {
			case "items", "nextPageToken", "warning", "code", "unreachables", "routers", "name", "region", "nats", "selfLink":
			default:
				region := strings.TrimPrefix(key, "regions/")
				if key != "regions/"+region || !networkRegionPattern.MatchString(region) {
					return false
				}
			}
			if !googleRouterProjectionKeys(field) {
				return false
			}
		}
	case []any:
		for _, field := range v {
			if !googleRouterProjectionKeys(field) {
				return false
			}
		}
	}
	return true
}

// Buffer and validate the exact projection before the generated protobuf
// decoder can discard unknown fields or normalize missing/ambiguous data.
// The byte allowance is shared across every page of one observation.
type googleRoutersHTTP struct {
	base    http.RoundTripper
	project string
	bytes   int64
}

func (t *googleRoutersHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	invalid := errors.New("Google routers transport rejected")
	if request == nil || request.URL == nil || request.URL.Scheme != "https" || request.URL.Host != "compute.googleapis.com" || request.URL.User != nil || request.URL.Fragment != "" ||
		request.URL.EscapedPath() != "/compute/v1/projects/"+t.project+"/aggregated/routers" || request.Method != http.MethodGet || (request.Host != "" && request.Host != request.URL.Host) || request.Context().Err() != nil {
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
	query.Set("fields", googleRoutersProjection)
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
	if response.StatusCode >= 200 && response.StatusCode < 300 && !validGoogleRouterPage(raw, t.project) {
		return nil, invalid
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
