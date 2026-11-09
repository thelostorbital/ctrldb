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
	"github.com/thelostorbital/ctrldb/internal/runner"
	"google.golang.org/api/option"
)

const googleRegionsProjection = "items(name,status,deprecated(state),selfLink),nextPageToken,warning(code)"

func googleRegionsFailure() error { return &ReadError{kind: ReadFailureSchema, source: schemaRegions} }

func (c *ReadClient) googleRegions(ctx context.Context, common commandContext) ([]byte, error) {
	if c.googleIdentity == nil {
		return c.run(ctx, schemaRegions, globalArguments(common, "compute", "regions", "list", "--format=json(name,status,deprecated.state,selfLink)"))
	}
	if ctx == nil || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, googleRegionsFailure()
	}
	target := googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}
	result, err := c.reusedReadFor(ctx, "google-regions", target, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		tracing, started := providerTraceEnabled(), time.Now()
		raw, err := c.googleIdentity.regions(bounded, target)
		if tracing {
			// Keep the existing logical command identity in forensic records only.
			// The supported client above dispatches typed API requests, never argv.
			result, traceErr := runner.Result{Stdout: raw}, err
			if err != nil {
				result.ExitCode = 1
				if bounded.Err() != nil {
					traceErr = bounded.Err()
				}
			}
			traceProvider(globalArguments(common, "compute", "regions", "list", "--format=json(name,status,deprecated.state,selfLink)"), "", "google-client", started, result, traceErr)
		}
		return runner.Result{Stdout: raw}, err
	})
	return result.Stdout, err
}

func (r *googleIdentityReader) regions(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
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
	transport := &googleRegionsHTTP{base: r.base, project: identity.Project}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, googleRegionsFailure()
	}
	httpClient.Transport = googleReadContextHTTP{ctx: ctx, base: httpClient.Transport}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := compute.NewRegionsRESTClient(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, googleRegionsFailure()
	}
	defer client.Close()
	// No filter, partial-success opt-in, default retry, or new timeout. Every
	// page belongs to the same verified project and caller-bounded operation.
	pages := client.List(ctx, &computepb.ListRegionsRequest{Project: identity.Project}, gax.WithRetry(func() gax.Retryer { return nil }))
	seenTokens := map[string]bool{"": true}
	seenRegions := map[string]bool{}
	values := make([]regionWire, 0)
	token := ""
	for {
		items, next, err := pages.InternalFetch(500, token)
		if err != nil || ctx.Err() != nil {
			return nil, googleRegionsFailure()
		}
		for _, item := range items {
			if item == nil || seenRegions[item.GetName()] {
				return nil, googleRegionsFailure()
			}
			value := regionWire{Name: item.GetName(), Status: item.GetStatus(), SelfLink: item.GetSelfLink()}
			if item.Deprecated != nil {
				value.Deprecated = &deprecatedWire{State: item.Deprecated.GetState()}
			}
			if !validGoogleRegion(value, identity.Project) {
				return nil, googleRegionsFailure()
			}
			seenRegions[value.Name] = true
			values = append(values, value)
		}
		if next == "" {
			break
		}
		if seenTokens[next] {
			return nil, googleRegionsFailure()
		}
		seenTokens[next] = true
		token = next
	}
	raw, err := json.Marshal(values)
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, googleRegionsFailure()
	}
	return raw, nil
}

func validGoogleRegion(value regionWire, project string) bool {
	_, ok := availability(value.Status, value.Deprecated)
	return ok && networkRegionPattern.MatchString(value.Name) && computeSelfLinkMatches(value.SelfLink, "projects/"+project+"/regions/"+value.Name)
}

// Buffer and validate the exact projection before the generated protobuf
// decoder can discard unknown fields or normalize missing/ambiguous data.
// The byte allowance is shared across every page of one observation.
type googleRegionsHTTP struct {
	base    http.RoundTripper
	project string
	bytes   int64
}

func (t *googleRegionsHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	invalid := errors.New("Google regions transport rejected")
	if request == nil || request.URL == nil || request.URL.Scheme != "https" || request.URL.Host != "compute.googleapis.com" || request.URL.User != nil || request.URL.Fragment != "" ||
		request.URL.EscapedPath() != "/compute/v1/projects/"+t.project+"/regions" || request.Method != http.MethodGet || (request.Host != "" && request.Host != request.URL.Host) || request.Context().Err() != nil {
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
	query.Set("fields", googleRegionsProjection)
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
		var page struct {
			Items         []*regionWire `json:"items"`
			NextPageToken string        `json:"nextPageToken"`
			Warning       *struct {
				Code string `json:"code"`
			} `json:"warning"`
		}
		if decodeVersionJSON(raw, &page) != nil {
			return nil, invalid
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil || fields == nil {
			return nil, invalid
		}
		for _, v := range fields {
			if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
				return nil, invalid
			}
		}
		if !googleTopologyExactKeys(fields) {
			return nil, invalid
		}
		if page.Warning != nil && (page.Warning.Code != "NO_RESULTS_ON_PAGE" || len(page.Items) != 0) {
			return nil, invalid
		}
		for _, item := range page.Items {
			if item == nil || !validGoogleRegion(*item, t.project) {
				return nil, invalid
			}
		}
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
