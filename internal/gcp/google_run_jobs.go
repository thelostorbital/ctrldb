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
	"slices"
	"strings"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	"github.com/thelostorbital/ctrldb/internal/runner"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	runapi "google.golang.org/api/run/v1"
)

const googleRunJobsProjection = "items(metadata(name)),metadata(continue),unreachable"

func googleRunJobsFailure() error {
	return &ReadError{kind: ReadFailureSchema, source: schemaRunJobs}
}

func (c *ReadClient) googleRunJobs(ctx context.Context, common commandContext) ([]byte, error) {
	if c == nil || ctx == nil || ctx.Err() != nil || c.commandTimeout <= 0 || c.commandTimeout > readTimeout || !networkRegionPattern.MatchString(common.region) {
		return nil, googleRunJobsFailure()
	}
	if c.googleIdentity == nil {
		return c.run(ctx, schemaRunJobs, globalArguments(common, "run", "jobs", "list", "--region="+common.region, "--format=json(metadata.name)"))
	}
	target := googleIdentityTarget{common.account, common.project, common.projectNumber}
	result, err := c.reusedReadFor(ctx, "google-run-jobs", struct {
		Identity googleIdentityTarget
		Region   string
	}{target, common.region}, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.runJobs(bounded, target, common.region)
		return runner.Result{Stdout: raw}, err
	})
	return result.Stdout, err
}

func (r *googleIdentityReader) runJobs(ctx context.Context, target googleIdentityTarget, region string) ([]byte, error) {
	if !networkRegionPattern.MatchString(region) {
		return nil, googleRunJobsFailure()
	}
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
	transport := &googleRunJobsHTTP{base: r.base, project: identity.Project, region: region}
	client, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{identity.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return nil, googleRunJobsFailure()
	}
	client.Timeout = 30 * time.Second
	client.CheckRedirect = noGoogleIdentityRedirect
	api, err := runapi.NewService(ctx, option.WithHTTPClient(client), option.WithEndpoint("https://"+region+"-run.googleapis.com/"), option.WithLogger(logger))
	if err != nil {
		return nil, googleRunJobsFailure()
	}
	rows := make([]runJobWire, 0)
	seenTokens := map[string]bool{"": true}
	seenNames := map[string]bool{}
	for {
		// Use the same v1 regional namespace and default page size as the SDK.
		// Do dispatches once, with no automatic retry.
		call := api.Namespaces.Jobs.List("namespaces/" + identity.Project).Fields(googleapi.Field(googleRunJobsProjection)).Context(ctx)
		if transport.token != "" {
			call.Continue(transport.token)
		}
		page, err := call.Do()
		if err != nil || page == nil || ctx.Err() != nil {
			return nil, googleRunJobsFailure()
		}
		for _, value := range transport.rows {
			if seenNames[value.Metadata.Name] {
				return nil, googleRunJobsFailure()
			}
			seenNames[value.Metadata.Name] = true
			rows = append(rows, value)
		}
		token := ""
		if page.Metadata != nil {
			token = page.Metadata.Continue
		}
		if token == "" {
			break
		}
		if seenTokens[token] {
			return nil, googleRunJobsFailure()
		}
		seenTokens[token] = true
		transport.token = token
	}
	// gcloud's regional ListJobs sorts by name before its JSON projection.
	slices.SortFunc(rows, func(a, b runJobWire) int { return strings.Compare(a.Metadata.Name, b.Metadata.Name) })

	raw, err := json.Marshal(rows)
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, googleRunJobsFailure()
	}
	return raw, nil
}

type googleRunJobsHTTP struct {
	base    http.RoundTripper
	project string
	region  string
	token   string
	bytes   int64
	rows    []runJobWire
}

func (t *googleRunJobsHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google Cloud Run job list transport rejected")
	if req == nil || req.URL == nil || !iamProjectIDPattern.MatchString(t.project) || !networkRegionPattern.MatchString(t.region) || req.URL.Scheme != "https" || req.URL.Host != t.region+"-run.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/apis/run.googleapis.com/v1/namespaces/"+t.project+"/jobs" || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" {
		return nil, invalid
	}
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || q.Get("fields") != googleRunJobsProjection || q.Get("continue") != t.token || q.Get("alt") != "json" || q.Get("prettyPrint") != "false" {
		return nil, invalid
	}
	for k, v := range q {
		if len(v) != 1 || (k != "fields" && k != "continue" && k != "alt" && k != "prettyPrint") {
			return nil, invalid
		}
	}
	response, err := t.base.RoundTrip(req)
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
			Items    []runJobWire `json:"items"`
			Metadata struct {
				Continue string `json:"continue"`
			} `json:"metadata"`
			Unreachable []string `json:"unreachable"`
		}
		if decodeVersionJSON(raw, &page) != nil || !runJobsValidFields(raw) || len(page.Unreachable) != 0 {
			return nil, invalid
		}
		for _, row := range page.Items {
			if !networkNamePattern.MatchString(row.Metadata.Name) {
				return nil, invalid
			}
		}
		t.rows = page.Items
	}

	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}

// Reject null and noncanonical field names before decoding can turn ambiguous
// evidence into zero values or accept case-insensitive aliases.
func runJobsValidFields(raw []byte) bool {
	var value any
	if json.Unmarshal(raw, &value) != nil {
		return false
	}
	var valid func(any) bool
	valid = func(v any) bool {
		switch x := v.(type) {
		case nil:
			return false
		case map[string]any:
			for key, child := range x {
				switch key {
				case "items", "metadata", "name", "continue", "unreachable":
				default:
					return false
				}
				if !valid(child) {
					return false
				}
			}
		case []any:
			for _, child := range x {
				if !valid(child) {
					return false
				}
			}
		}
		return true
	}
	return valid(value)
}
