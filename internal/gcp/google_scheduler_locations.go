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
	"net/url"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	scheduler "cloud.google.com/go/scheduler/apiv1"
	"github.com/googleapis/gax-go/v2"
	"github.com/thelostorbital/ctrldb/internal/runner"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"
	locationpb "google.golang.org/genproto/googleapis/cloud/location"
)

const googleSchedulerLocationsProjection = "locations(locationId),nextPageToken"

func googleSchedulerLocationsFailure() error {
	return &ReadError{kind: ReadFailureSchema, source: "BackupSchedulerLocations"}
}

func (c *ReadClient) googleSchedulerLocations(ctx context.Context, common commandContext) ([]byte, error) {
	if c == nil || ctx == nil || ctx.Err() != nil || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, googleSchedulerLocationsFailure()
	}
	if c.googleIdentity == nil {
		return c.run(ctx, "BackupSchedulerLocations", globalArguments(common, "scheduler", "locations", "list", "--format=json(locationId)"))
	}
	target := googleIdentityTarget{common.account, common.project, common.projectNumber}
	result, err := c.reusedReadFor(ctx, "google-scheduler-locations", target, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.schedulerLocations(bounded, target)
		return runner.Result{Stdout: raw}, err
	})
	return result.Stdout, err
}

func (r *googleIdentityReader) schedulerLocations(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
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
	transport := &googleSchedulerLocationsHTTP{base: r.base, target: target, seenTokens: map[string]bool{}}
	client, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{identity.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return nil, googleSchedulerLocationsFailure()
	}
	client.Transport = googleReadContextHTTP{ctx: ctx, base: client.Transport}
	client.Timeout = 30 * time.Second
	client.CheckRedirect = noGoogleIdentityRedirect
	api, err := scheduler.NewCloudSchedulerRESTClient(ctx, option.WithHTTPClient(client), option.WithEndpoint("https://cloudscheduler.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, googleSchedulerLocationsFailure()
	}
	defer func() { _ = api.Close() }()
	// Preserve the SDK default page size, project parent and location-ID-only list.
	// Next uses the supported iterator interface; no SDK retries are enabled.
	pages := api.ListLocations(ctx, &locationpb.ListLocationsRequest{Name: "projects/" + identity.Project}, gax.WithRetry(func() gax.Retryer { return nil }))
	rows := make([]googleSchedulerLocationWire, 0)
	seen := map[string]bool{}
	for {
		item, err := pages.Next()
		if err == iterator.Done {
			break
		}
		if err != nil || item == nil || ctx.Err() != nil {
			return nil, googleSchedulerLocationsFailure()
		}
		value := googleSchedulerLocationWire{LocationID: item.GetLocationId()}
		if !runRegionPattern.MatchString(value.LocationID) || seen[value.LocationID] {
			return nil, googleSchedulerLocationsFailure()
		}
		seen[value.LocationID] = true
		rows = append(rows, value)
	}
	raw, err := json.Marshal(rows)
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, googleSchedulerLocationsFailure()
	}
	return raw, nil
}

type googleSchedulerLocationsHTTP struct {
	base       http.RoundTripper
	target     googleIdentityTarget
	token      string
	bytes      int64
	seenTokens map[string]bool
}

func (t *googleSchedulerLocationsHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google scheduler locations transport rejected")
	if req == nil || req.URL == nil || !iamProjectIDPattern.MatchString(t.target.Project) || req.URL.Scheme != "https" || req.URL.Host != "cloudscheduler.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/v1/projects/"+t.target.Project+"/locations" || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" {
		return nil, invalid
	}
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || q.Get("$alt") != "json;enum-encoding=int" || q.Get("pageToken") != t.token || t.seenTokens[t.token] {
		return nil, invalid
	}
	for k, v := range q {
		if len(v) != 1 || (k != "$alt" && k != "pageToken") {
			return nil, invalid
		}
	}
	if t.seenTokens == nil {
		t.seenTokens = map[string]bool{}
	}
	t.seenTokens[t.token] = true
	projected := req.Clone(req.Context())
	q.Set("fields", googleSchedulerLocationsProjection)
	projected.URL.RawQuery = q.Encode()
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
	if err != nil || t.bytes > readStdoutLimit || req.Context().Err() != nil {
		return nil, invalid
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		var page struct {
			Locations     []json.RawMessage `json:"locations"`
			NextPageToken string            `json:"nextPageToken"`
		}
		var fields map[string]json.RawMessage
		if decodeVersionJSON(raw, &page) != nil || json.Unmarshal(raw, &fields) != nil || fields == nil {
			return nil, invalid
		}
		for k, v := range fields {
			if (k != "locations" && k != "nextPageToken") || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
				return nil, invalid
			}
		}
		for _, row := range page.Locations {
			var value googleSchedulerLocationWire
			var fields map[string]json.RawMessage
			if decodeVersionJSON(row, &value) != nil || json.Unmarshal(row, &fields) != nil || fields == nil {
				return nil, invalid
			}
			for k, v := range fields {
				if k != "locationId" || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
					return nil, invalid
				}
			}
		}
		t.token = page.NextPageToken
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}

type googleSchedulerLocationWire struct {
	LocationID string `json:"locationId"`
}
