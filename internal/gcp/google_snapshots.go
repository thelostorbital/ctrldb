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

const googleSnapshotsProjection = "items(name,selfLink),nextPageToken,warning(code)"

func googleSnapshotsFailure() error {
	return &ReadError{kind: ReadFailureSchema, source: schemaSnapshots}
}

func (c *ReadClient) googleSnapshots(ctx context.Context, common commandContext) ([]byte, error) {
	if c.googleIdentity == nil {
		return c.run(ctx, schemaSnapshots, globalArguments(common, "compute", "snapshots", "list", "--format=json(name,selfLink)"))
	}
	if ctx == nil || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, googleSnapshotsFailure()
	}
	target := googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}
	result, err := c.reusedReadFor(ctx, "google-snapshots", target, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.snapshots(bounded, target)
		return runner.Result{Stdout: raw}, err
	})
	return result.Stdout, err
}

func (r *googleIdentityReader) snapshots(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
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
	transport := &googleSnapshotsHTTP{base: r.base, project: identity.Project}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, googleSnapshotsFailure()
	}
	httpClient.Transport = googleReadContextHTTP{ctx: ctx, base: httpClient.Transport}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := compute.NewSnapshotsRESTClient(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, googleSnapshotsFailure()
	}
	defer func() { _ = client.Close() }()
	// No filter, partial-success opt-in, default retry, or new timeout. Every
	// page belongs to the same verified project and caller-bounded operation.
	pages := client.List(ctx, &computepb.ListSnapshotsRequest{Project: identity.Project}, gax.WithRetry(func() gax.Retryer { return nil }))
	seenTokens := map[string]bool{"": true}
	seenSnapshots := map[string]bool{}
	values := make([]namedGlobalWire, 0)
	token := ""
	for {
		items, next, err := pages.InternalFetch(500, token)
		if err != nil || ctx.Err() != nil {
			return nil, googleSnapshotsFailure()
		}
		for _, item := range items {
			if item == nil || seenSnapshots[item.GetName()] {
				return nil, googleSnapshotsFailure()
			}
			value := namedGlobalWire{Name: item.GetName(), SelfLink: item.GetSelfLink()}
			if !validGoogleSnapshot(value, identity.Project) {
				return nil, googleSnapshotsFailure()
			}
			seenSnapshots[value.Name] = true
			values = append(values, value)
		}
		if next == "" {
			break
		}
		if seenTokens[next] {
			return nil, googleSnapshotsFailure()
		}
		seenTokens[next] = true
		token = next
	}
	raw, err := json.Marshal(values)
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, googleSnapshotsFailure()
	}
	return raw, nil
}

func validGoogleSnapshot(value namedGlobalWire, project string) bool {
	return networkNamePattern.MatchString(value.Name) && computeSelfLinkMatches(value.SelfLink, "projects/"+project+"/global/snapshots/"+value.Name)
}

// Buffer and validate the exact projection before the generated protobuf
// decoder can discard unknown fields or normalize missing/ambiguous data.
// The byte allowance is shared across every page of one observation.
type googleSnapshotsHTTP struct {
	base    http.RoundTripper
	project string
	bytes   int64
}

func (t *googleSnapshotsHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	invalid := errors.New("google snapshots transport rejected")
	if request == nil || request.URL == nil || request.URL.Scheme != "https" || request.URL.Host != "compute.googleapis.com" || request.URL.User != nil || request.URL.Fragment != "" ||
		request.URL.EscapedPath() != "/compute/v1/projects/"+t.project+"/global/snapshots" || request.Method != http.MethodGet || (request.Host != "" && request.Host != request.URL.Host) || request.Context().Err() != nil {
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
	query.Set("fields", googleSnapshotsProjection)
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
		var page struct {
			Items         []*namedGlobalWire `json:"items"`
			NextPageToken string             `json:"nextPageToken"`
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
		if !googleSnapshotListExactKeys(fields) {
			return nil, invalid
		}
		if page.Warning != nil && (page.Warning.Code != "NO_RESULTS_ON_PAGE" || len(page.Items) != 0) {
			return nil, invalid
		}
		for _, item := range page.Items {
			if item == nil || !validGoogleSnapshot(*item, t.project) {
				return nil, invalid
			}
		}
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}

// Keep raw field names intact until their exact spelling is validated. The
// typed decoder above remains responsible for duplicate, shape and value checks.
func googleSnapshotListExactKeys(fields map[string]json.RawMessage) bool {
	for key := range fields {
		if key != "items" && key != "nextPageToken" && key != "warning" {
			return false
		}
	}
	if raw := fields["warning"]; len(raw) > 0 {
		var warning map[string]json.RawMessage
		if json.Unmarshal(raw, &warning) != nil {
			return false
		}
		for key := range warning {
			if key != "code" {
				return false
			}
		}
	}
	if raw := fields["items"]; len(raw) > 0 {
		var rows []map[string]json.RawMessage
		if json.Unmarshal(raw, &rows) != nil {
			return false
		}
		for _, row := range rows {
			for key := range row {
				if key != "name" && key != "selfLink" {
					return false
				}
			}
		}
	}
	return true
}
