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
	"google.golang.org/api/option"
)

const googleTargetPendingOperationsProjection = "items(id,status),nextPageToken,warning(code)"

func googleTargetPendingOperationsFailure() error {
	return &ReadError{kind: ReadFailureSchema, source: "target pending operations"}
}

// Provider failures remain distinguishable from successful invalid evidence.
type googleTargetPendingProcessError struct{ error }

func (e *googleTargetPendingProcessError) Unwrap() error { return e.error }

func validGooglePendingTarget(project string, scope googleOperationScope, resource string) bool {
	path, ok := scope.path()
	if !ok || !iamProjectIDPattern.MatchString(project) {
		return false
	}
	prefix := "projects/" + project + "/" + path + "/"
	parts := strings.Split(strings.TrimPrefix(resource, prefix), "/")
	if !strings.HasPrefix(resource, prefix) || len(parts) != 2 || !networkNamePattern.MatchString(parts[1]) {
		return false
	}
	if scope.kind == "global" {
		return parts[0] == "networks" || parts[0] == "firewalls"
	}
	if scope.kind == "zones" {
		return parts[0] == "instances"
	}
	return parts[0] == "subnetworks" || parts[0] == "routers" || parts[0] == "addresses"
}

// Preserve the SDK word-boundary match: exact equality could hide an operation
// that the original preflight treated as blocking.
func googleTargetPendingFilter(resource string) string {
	escaped := strings.ReplaceAll(regexp.QuoteMeta("https://www.googleapis.com/compute/v1/"+resource), "-", `\-`)
	return `(targetLink eq ".*\b` + escaped + `\b.*")(status ne DONE)`
}

// Each selector preserves an existing operation-specific filter and projection.
// The zero value is the original targetLink pending-operation observation.
type googleOperationSelection struct {
	insertionID string
	operationID string
	pendingID   string
	deletionID  string
}

func (s googleOperationSelection) valid(scope string) bool {
	selected := 0
	for _, id := range []string{s.insertionID, s.operationID, s.pendingID, s.deletionID} {
		if id == "" {
			continue
		}
		if !validNetworkID(id) {
			return false
		}
		selected++
	}
	if scope == "zones" {
		return selected == 0
	}
	return selected <= 1 && (s.pendingID == "" || scope == "regions") && (s.deletionID == "" || scope == "global")
}

func (s googleOperationSelection) fullProjection() bool {
	return s.insertionID != "" || s.operationID != "" || s.deletionID != ""
}

func (s googleOperationSelection) filter(resource string) string {
	switch {
	case s.insertionID != "":
		return googleInsertionOperationsFilter(s.insertionID)
	case s.operationID != "":
		return "id eq " + s.operationID
	case s.pendingID != "":
		return googleNumericPendingFilter(s.pendingID)
	case s.deletionID != "":
		return `(targetId eq ` + s.deletionID + `)(operationType eq ".*\bdelete\b.*")`
	default:
		return googleTargetPendingFilter(resource)
	}
}

func (r *googleIdentityReader) targetPendingOperations(ctx context.Context, target googleIdentityTarget, scope googleOperationScope, resource string) ([]byte, error) {
	return r.targetOperationInventory(ctx, target, scope, resource, "", "")
}

// Pending, insertion and original-operation reads share the bounded scoped List.
// Their filters and closed projections remain separately selected before dispatch.
func (r *googleIdentityReader) targetOperationInventory(ctx context.Context, target googleIdentityTarget, scope googleOperationScope, resource, insertionID, operationID string) ([]byte, error) {
	return r.selectedOperationInventory(ctx, target, scope, resource, googleOperationSelection{insertionID: insertionID, operationID: operationID})
}

func (r *googleIdentityReader) selectedOperationInventory(ctx context.Context, target googleIdentityTarget, scope googleOperationScope, resource string, selection googleOperationSelection) ([]byte, error) {
	scopePath, ok := scope.path()
	if !ok || !validGooglePendingTarget(target.Project, scope, resource) || !selection.valid(scope.kind) {
		return nil, googleTargetPendingOperationsFailure()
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
	transport := &googleTargetPendingOperationsHTTP{base: r.base, project: identity.Project, scopePath: scopePath, resource: resource, googleOperationSelection: selection}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, googleTargetPendingOperationsFailure()
	}
	httpClient.Transport = googleReadContextHTTP{ctx: ctx, base: httpClient.Transport}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	opts := []option.ClientOption{option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger)}
	filter := selection.filter(resource)
	noRetry := gax.WithRetry(func() gax.Retryer { return nil })
	var pages *compute.OperationIterator
	switch scope.kind {
	case "global":
		client, err := compute.NewGlobalOperationsRESTClient(ctx, opts...)
		if err != nil {
			return nil, googleTargetPendingOperationsFailure()
		}
		defer func() { _ = client.Close() }()
		pages = client.List(ctx, &computepb.ListGlobalOperationsRequest{Project: identity.Project, Filter: &filter}, noRetry)
	case "regions":
		client, err := compute.NewRegionOperationsRESTClient(ctx, opts...)
		if err != nil {
			return nil, googleTargetPendingOperationsFailure()
		}
		defer func() { _ = client.Close() }()
		pages = client.List(ctx, &computepb.ListRegionOperationsRequest{Project: identity.Project, Region: scope.location, Filter: &filter}, noRetry)
	case "zones":
		client, err := compute.NewZoneOperationsRESTClient(ctx, opts...)
		if err != nil {
			return nil, googleTargetPendingOperationsFailure()
		}
		defer func() { _ = client.Close() }()
		pages = client.List(ctx, &computepb.ListZoneOperationsRequest{Project: identity.Project, Zone: scope.location, Filter: &filter}, noRetry)

	}
	seenTokens := map[string]bool{"": true}
	values := make([]json.RawMessage, 0)
	token := ""
	for {
		transport.receivedEvidence = false
		items, next, err := pages.InternalFetch(500, token)
		if err != nil || ctx.Err() != nil || len(items) != len(transport.items) {
			if !transport.receivedEvidence || ctx.Err() != nil {
				return nil, &googleTargetPendingProcessError{googleTargetPendingOperationsFailure()}
			}
			return nil, googleTargetPendingOperationsFailure()
		}
		// Preserve all entries, including missing fields or unexpected DONE status.
		// Canonicalize projected keys as the gcloud JSON printer does; retain exact
		// uint64 JSON strings and omitted fields instead of protobuf defaults.
		values = append(values, transport.items...)
		if next == "" {
			break
		}
		if seenTokens[next] {
			return nil, googleTargetPendingOperationsFailure()
		}
		seenTokens[next] = true
		token = next
	}
	raw, err := json.Marshal(values)
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, googleTargetPendingOperationsFailure()
	}
	return raw, nil
}

type googleTargetPendingOperationsHTTP struct {
	base      http.RoundTripper
	project   string
	scopePath string
	resource  string
	googleOperationSelection
	receivedEvidence bool
	items            []json.RawMessage
	bytes            int64
}

func (t *googleTargetPendingOperationsHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	invalid := errors.New("google pending operations transport rejected")
	if request == nil || request.URL == nil || request.URL.Scheme != "https" || request.URL.Host != "compute.googleapis.com" || request.URL.User != nil || request.URL.Fragment != "" ||
		request.URL.EscapedPath() != "/compute/v1/projects/"+t.project+"/"+t.scopePath+"/operations" || request.Method != http.MethodGet || (request.Host != "" && request.Host != request.URL.Host) || request.Context().Err() != nil || (request.Body != nil && request.Body != http.NoBody) || request.Header.Get("If-None-Match") != "" {
		return nil, invalid
	}
	if !t.valid(strings.Split(t.scopePath, "/")[0]) {
		return nil, invalid
	}
	query := request.URL.Query()
	filter := t.filter(t.resource)
	if query.Get("maxResults") != "500" || query.Get("filter") != filter {
		return nil, invalid
	}
	for key, values := range query {
		if len(values) != 1 || (key != "maxResults" && key != "pageToken" && key != "filter") {
			return nil, invalid
		}
	}
	projected := request.Clone(request.Context())
	query.Set("fields", googleTargetPendingOperationsProjection)
	if t.fullProjection() {
		query.Set("fields", googleInsertionOperationsProjection)
	}
	if t.pendingID != "" {
		query.Set("fields", "items(id),nextPageToken,warning(code)")
	}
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
			for key := range fields {
				if (t.pendingID != "" && key != "id") || !googleCreationOperationField(key, t.fullProjection()) {
					return nil, invalid
				}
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
