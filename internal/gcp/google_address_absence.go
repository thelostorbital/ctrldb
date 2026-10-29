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
	"regexp"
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

const googleAddressAbsenceProjection = "items(id,name,selfLink),nextPageToken,warning(code)"

type googleAddressAbsenceTarget struct {
	Identity googleIdentityTarget
	Region   string
	Name     string
}

func (t googleAddressAbsenceTarget) valid() bool {
	return iamHumanAccountPattern.MatchString(t.Identity.Account) && iamProjectIDPattern.MatchString(t.Identity.Project) && validNetworkID(t.Identity.ProjectNumber) && networkNamePattern.MatchString(t.Region) && networkNamePattern.MatchString(t.Name)
}
func googleAddressAbsenceFailure() error {
	return &ReadError{kind: ReadFailureSchema, source: "address absence"}
}

type googleAddressAbsenceProcessError struct{ error }

func (e *googleAddressAbsenceProcessError) Unwrap() error { return e.error }
func googleAddressAbsenceFilter(name string) string {
	escaped := strings.ReplaceAll(regexp.QuoteMeta(name), "-", `\-`)
	return `name eq ".*\b` + escaped + `\b.*"`
}
func (c *ReadClient) readAddressAbsence(ctx context.Context, common commandContext, region, name string) ([]byte, error) {
	target := googleAddressAbsenceTarget{Identity: googleIdentityTarget{common.account, common.project, common.projectNumber}, Region: region, Name: name}
	if c == nil || ctx == nil || ctx.Err() != nil || !target.valid() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, googleAddressAbsenceFailure()
	}
	if c.googleIdentity == nil {
		return c.run(ctx, "address absence", globalArguments(common, "compute", "addresses", "list", "--regions="+region, exactNameFilter(name), "--format=json(id,name,selfLink)"))
	}
	result, err := c.reusedReadFor(ctx, "google-address-absence", target, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.addressAbsence(bounded, target)
		return runner.Result{Stdout: raw}, err
	})
	return result.Stdout, err
}
func (r *googleIdentityReader) addressAbsence(ctx context.Context, target googleAddressAbsenceTarget) ([]byte, error) {
	if !target.valid() {
		return nil, googleAddressAbsenceFailure()
	}
	creds, err := r.identityCredentials(ctx, target.Identity)
	if err != nil {
		return nil, err
	}
	defer r.closeIdle()
	identity, err := r.readWithCredentials(ctx, target.Identity, creds)
	if err != nil {
		return nil, err
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleAddressAbsenceHTTP{base: r.base, project: identity.Project, name: target.Name, region: target.Region}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, googleAddressAbsenceFailure()
	}
	httpClient.Transport = googleReadContextHTTP{ctx: ctx, base: httpClient.Transport}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	opts := []option.ClientOption{option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger)}
	filter := googleAddressAbsenceFilter(target.Name)
	noRetry := gax.WithRetry(func() gax.Retryer { return nil })
	client, err := compute.NewAddressesRESTClient(ctx, opts...)
	if err != nil {
		return nil, googleAddressAbsenceFailure()
	}
	defer func() { _ = client.Close() }()
	pages := client.List(ctx, &computepb.ListAddressesRequest{Project: identity.Project, Region: target.Region, Filter: &filter}, noRetry)

	seenTokens := map[string]bool{"": true}
	values := make([]json.RawMessage, 0)
	token := ""
	for {
		transport.receivedEvidence = false
		items, next, err := pages.InternalFetch(500, token)
		if err != nil || ctx.Err() != nil || len(items) != len(transport.items) {
			if !transport.receivedEvidence || ctx.Err() != nil {
				return nil, &googleAddressAbsenceProcessError{googleAddressAbsenceFailure()}
			}
			return nil, googleAddressAbsenceFailure()
		}
		// Preserve every returned row for the unchanged empty-list decision.
		// Canonicalize projected keys as the gcloud JSON printer does; retain exact
		// uint64 JSON strings and omitted fields instead of protobuf defaults.
		values = append(values, transport.items...)
		if next == "" {
			break
		}
		if seenTokens[next] {
			return nil, googleAddressAbsenceFailure()
		}
		seenTokens[next] = true
		token = next
	}
	raw, err := json.Marshal(values)
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, googleAddressAbsenceFailure()
	}
	return raw, nil
}

type googleAddressAbsenceHTTP struct {
	receivedEvidence bool
	base             http.RoundTripper
	project          string
	name             string
	region           string
	items            []json.RawMessage
	bytes            int64
}

func (t *googleAddressAbsenceHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	invalid := errors.New("google address absence transport rejected")
	if request == nil || request.URL == nil || request.URL.Scheme != "https" || request.URL.Host != "compute.googleapis.com" || request.URL.User != nil || request.URL.Fragment != "" ||
		request.URL.EscapedPath() != "/compute/v1/projects/"+t.project+"/regions/"+t.region+"/addresses" || request.Method != http.MethodGet || (request.Host != "" && request.Host != request.URL.Host) || request.Context().Err() != nil || (request.Body != nil && request.Body != http.NoBody) || request.Header.Get("If-None-Match") != "" {
		return nil, invalid
	}
	query := request.URL.Query()
	if query.Get("maxResults") != "500" || query.Get("filter") != googleAddressAbsenceFilter(t.name) {
		return nil, invalid
	}
	for key, values := range query {
		if len(values) != 1 || (key != "maxResults" && key != "pageToken" && key != "filter") {
			return nil, invalid
		}
	}
	projected := request.Clone(request.Context())
	query.Set("fields", googleAddressAbsenceProjection)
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
		var page struct {
			Items         []json.RawMessage `json:"items"`
			NextPageToken string            `json:"nextPageToken"`
			Warning       *struct {
				Code string `json:"code"`
			} `json:"warning"`
		}
		if decodeNetworkProviderJSON(raw, &page) != nil {
			return nil, invalid
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil || fields == nil {
			return nil, invalid
		}
		for key, v := range fields {
			if key != "items" && key != "nextPageToken" && key != "warning" {
				return nil, invalid
			}
			if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
				return nil, invalid
			}
		}
		if warning, exists := fields["warning"]; exists {
			var keys map[string]json.RawMessage
			if json.Unmarshal(warning, &keys) != nil || len(keys) != 1 || keys["code"] == nil {
				return nil, invalid
			}
		}
		if page.Warning != nil && (page.Warning.Code != "NO_RESULTS_ON_PAGE" || len(page.Items) != 0) {
			return nil, invalid
		}
		t.items = make([]json.RawMessage, 0, len(page.Items))
		for _, item := range page.Items {
			var fields map[string]json.RawMessage
			if decodeNetworkProviderJSON(item, &fields) != nil || fields == nil {
				return nil, invalid
			}
			if !googleAddressAbsenceFields(item, fields) {
				return nil, invalid
			}
			encoded, err := json.Marshal(fields)
			if err != nil {
				return nil, invalid
			}
			t.items = append(t.items, encoded)
		}
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}

func googleAddressAbsenceFields(raw []byte, fields map[string]json.RawMessage) bool {
	var typed struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		SelfLink string `json:"selfLink"`
	}
	if decodeNetworkProviderJSON(raw, &typed) != nil {
		return false
	}
	for key, value := range fields {
		if (key != "id" && key != "name" && key != "selfLink") || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return false
		}
	}
	return true
}
