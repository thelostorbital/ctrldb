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
	serviceusage "cloud.google.com/go/serviceusage/apiv1"
	"cloud.google.com/go/serviceusage/apiv1/serviceusagepb"
	"github.com/googleapis/gax-go/v2"
	"github.com/thelostorbital/ctrldb/internal/runner"
	"google.golang.org/api/option"
)

const googleServicesProjection = "services(name,parent,config(name),state),nextPageToken"

func googleServicesFailure() error { return &ReadError{kind: ReadFailureSchema, source: schemaAPIs} }

func (c *ReadClient) enabledServices(ctx context.Context, common commandContext) ([]byte, error) {
	if c.googleIdentity == nil {
		return c.run(ctx, schemaAPIs, globalArguments(common, "services", "list", "--enabled", "--format=json(config.name,state)"))
	}
	if ctx == nil || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, googleServicesFailure()
	}
	target := googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}
	result, err := c.reusedReadFor(ctx, "google-enabled-services", target, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		tracing, started := providerTraceEnabled(), time.Now()
		raw, err := c.googleIdentity.enabledServices(bounded, target)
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
			traceProvider(globalArguments(common, "services", "list", "--enabled", "--format=json(config.name,state)"), "", "google-client", started, result, traceErr)
		}
		return runner.Result{Stdout: raw}, err
	})
	return result.Stdout, err
}

func (r *googleIdentityReader) enabledServices(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
	creds, err := r.identityCredentials(ctx, target)
	if err != nil {
		return nil, err
	}
	defer r.closeIdle()
	identity, err := r.readWithCredentials(ctx, target, creds)
	if err != nil {
		return nil, err
	}
	parent := "projects/" + identity.ProjectNumber
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleServicesHTTP{base: r.base, parent: parent}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, googleServicesFailure()
	}
	httpClient.Transport = googleReadContextHTTP{ctx: ctx, base: httpClient.Transport}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := serviceusage.NewRESTClient(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://serviceusage.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, googleServicesFailure()
	}
	defer client.Close()
	// Explicitly disable retries; an error discards the entire observation.
	pages := client.ListServices(ctx, &serviceusagepb.ListServicesRequest{Parent: parent, Filter: "state:ENABLED"}, gax.WithRetry(func() gax.Retryer { return nil }))
	seenTokens := map[string]bool{"": true}
	seenServices := map[string]bool{}
	values := make([]serviceWire, 0)
	token := ""
	for {
		items, next, err := pages.InternalFetch(50, token)
		if err != nil || ctx.Err() != nil {
			return nil, googleServicesFailure()
		}
		for _, item := range items {
			if item == nil || item.Config == nil || item.State != serviceusagepb.State_ENABLED || !servicePattern.MatchString(item.Config.Name) ||
				item.Parent != parent || item.Name != parent+"/services/"+item.Config.Name || seenServices[item.Config.Name] {
				return nil, googleServicesFailure()
			}
			seenServices[item.Config.Name] = true
			value := serviceWire{State: "ENABLED"}
			value.Config.Name = item.Config.Name
			values = append(values, value)
		}
		if next == "" {
			break
		}
		if seenTokens[next] {
			return nil, googleServicesFailure()
		}
		seenTokens[next] = true
		token = next
	}
	raw, err := json.Marshal(values)
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, googleServicesFailure()
	}
	return raw, nil
}

// This transport has only a single read capability. The documented partial
// response projection is applied before dispatch; its strict wire validation
// precedes the generated client's permissive protobuf decoder. Total response
// bytes across pages retain the old process output bound.
type googleServicesHTTP struct {
	base   http.RoundTripper
	parent string
	bytes  int64
}

func (t *googleServicesHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	invalid := errors.New("Google services transport rejected")
	if request == nil || request.URL == nil || request.URL.Scheme != "https" || request.URL.Host != "serviceusage.googleapis.com" ||
		request.URL.User != nil || request.URL.Fragment != "" || request.URL.EscapedPath() != "/v1/"+t.parent+"/services" || request.Method != http.MethodGet ||
		(request.Host != "" && request.Host != request.URL.Host) || request.Context().Err() != nil {
		return nil, invalid
	}
	query := request.URL.Query()
	if query.Get("filter") != "state:ENABLED" || query.Get("pageSize") != "50" {
		return nil, invalid
	}
	for key, values := range query {
		if len(values) != 1 || (key != "filter" && key != "pageSize" && key != "pageToken") {
			return nil, invalid
		}
	}
	projected := request.Clone(request.Context())
	query.Set("fields", googleServicesProjection)
	projected.URL.RawQuery = query.Encode()
	response, err := t.base.RoundTrip(projected)
	if err != nil || response == nil || response.Body == nil {
		return nil, invalid
	}
	remaining := readStdoutLimit - t.bytes
	raw, err := io.ReadAll(io.LimitReader(response.Body, remaining+1))
	_ = response.Body.Close()
	t.bytes += int64(len(raw))
	if err != nil || t.bytes > readStdoutLimit || request.Context().Err() != nil {
		return nil, invalid
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		var page struct {
			Services []*struct {
				Name   string `json:"name"`
				Parent string `json:"parent"`
				Config *struct {
					Name string `json:"name"`
				} `json:"config"`
				State string `json:"state"`
			} `json:"services"`
			NextPageToken string `json:"nextPageToken"`
		}
		if decodeVersionJSON(raw, &page) != nil {
			return nil, invalid
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil || fields == nil {
			return nil, invalid
		}
		for key, value := range fields {
			if (key != "services" && key != "nextPageToken") || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				return nil, invalid
			}
		}
		if !googleServiceRowsExactKeys(fields["services"]) {
			return nil, invalid
		}
		for _, item := range page.Services {
			if item == nil || item.Config == nil || item.Config.Name == "" || item.State != "ENABLED" || item.Parent != t.parent || item.Name != t.parent+"/services/"+item.Config.Name {
				return nil, invalid
			}
		}
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}

// Check spelling at both row levels before protobuf decoding can discard aliases.
// The existing typed decoder retains responsibility for values and nulls.
func googleServiceRowsExactKeys(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return true
	}
	var rows []map[string]json.RawMessage
	if json.Unmarshal(raw, &rows) != nil {
		return false
	}
	for _, row := range rows {
		for key := range row {
			switch key {
			case "name", "parent", "config", "state":
			default:
				return false
			}
		}
		var config map[string]json.RawMessage
		if json.Unmarshal(row["config"], &config) != nil {
			return false
		}
		for key := range config {
			if key != "name" {
				return false
			}
		}
	}
	return true
}
