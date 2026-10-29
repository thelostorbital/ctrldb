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
	"strconv"
	"strings"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	compute "cloud.google.com/go/compute/apiv1"
	"cloud.google.com/go/compute/apiv1/computepb"
	"github.com/googleapis/gax-go/v2"
	"google.golang.org/api/option"
)

const googleInstanceInventoryProjection = "items/*(instances(id,name,zone),warning(code)),nextPageToken,warning(code),unreachables"

func googleInstanceInventoryFailure() error {
	return &ReadError{kind: ReadFailureSchema, source: "numeric instance inventory"}
}

func (c *ReadClient) readCompleteInstanceInventory(ctx context.Context, common commandContext) ([]byte, error) {
	target := googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}
	if c == nil || ctx == nil || ctx.Err() != nil || !accountPattern.MatchString(target.Account) || !iamProjectIDPattern.MatchString(target.Project) || !validNetworkID(target.ProjectNumber) || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, googleInstanceInventoryFailure()
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
	defer cancel()
	if c.googleIdentity == nil {
		return c.run(bounded, "numeric VM deletion project inventory", globalArguments(common, "compute", "instances", "list", "--format=json(id,name,zone)"))
	}
	return c.googleIdentity.instanceInventory(bounded, target)
}

func (r *googleIdentityReader) instanceInventory(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
	return r.selectedInstanceInventory(ctx, target, "")
}

func (r *googleIdentityReader) selectedInstanceInventory(ctx context.Context, target googleIdentityTarget, name string) ([]byte, error) {
	if name != "" && !networkNamePattern.MatchString(name) {
		return nil, googleInstanceInventoryFailure()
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
	transport := &googleInstanceInventoryHTTP{base: r.base, project: identity.Project, name: name}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, googleInstanceInventoryFailure()
	}
	httpClient.Transport = googleReadContextHTTP{ctx: ctx, base: httpClient.Transport}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := compute.NewInstancesRESTClient(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, googleInstanceInventoryFailure()
	}
	defer func() { _ = client.Close() }()
	// No partial-success opt-in, default retry, or new timeout. Every
	// page belongs to the same verified project and caller-bounded operation.
	includeAllScopes := true
	request := &computepb.AggregatedListInstancesRequest{Project: identity.Project, IncludeAllScopes: &includeAllScopes}
	if name != "" {
		filter := googleInstanceAbsenceFilter(name)
		request.Filter = &filter
	}
	pages := client.AggregatedList(ctx, request, gax.WithRetry(func() gax.Retryer { return nil }))
	seenTokens := map[string]bool{"": true}
	seenInstances := map[string]bool{}
	seenIDs := map[string]bool{}
	values := make([]instanceAbsenceWire, 0)
	token := ""
	for {
		items, next, err := pages.InternalFetch(500, token)
		if err != nil || ctx.Err() != nil {
			return nil, googleInstanceInventoryFailure()
		}
		for _, scope := range items {
			if scope.Value == nil {
				return nil, googleInstanceInventoryFailure()
			}
			for _, item := range scope.Value.GetInstances() {
				if item == nil {
					return nil, googleInstanceInventoryFailure()
				}
				value := instanceAbsenceWire{ID: strconv.FormatUint(item.GetId(), 10), Name: item.GetName(), Zone: item.GetZone()}
				key := scope.Key + "/" + value.Name
				if !validGoogleInstanceInventoryItem(value, identity.Project, scope.Key) || seenInstances[key] || seenIDs[value.ID] {
					return nil, googleInstanceInventoryFailure()
				}
				seenInstances[key], seenIDs[value.ID] = true, true
				values = append(values, value)
			}
		}
		if next == "" {
			break
		}
		if seenTokens[next] {
			return nil, googleInstanceInventoryFailure()
		}
		seenTokens[next] = true
		token = next
	}
	raw, err := json.MarshalIndent(values, "", "  ")
	raw = append(raw, '\n')
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, googleInstanceInventoryFailure()
	}
	return raw, nil
}

func validGoogleInstanceInventoryItem(value instanceAbsenceWire, project, scope string) bool {
	zone, ok := normalizeComputeLocation(value.Zone, project, "zones")
	return ok && hostDiskZonePattern.MatchString(zone) && scope == "zones/"+zone && computeSelfLinkMatches(value.Zone, "projects/"+project+"/zones/"+zone) && validNetworkID(value.ID) && networkNamePattern.MatchString(value.Name)
}

type googleInstanceInventoryScope struct {
	Instances []*instanceAbsenceWire `json:"instances"`
	Warning   *googleInstanceWarning `json:"warning"`
}

type googleInstanceInventoryPage struct {
	Items         map[string]*googleInstanceInventoryScope `json:"items"`
	NextPageToken string                                   `json:"nextPageToken"`
	Warning       *googleInstanceWarning                   `json:"warning"`
	Unreachables  []string                                 `json:"unreachables"`
}

func validGoogleInstanceInventoryPage(raw []byte, project string) bool {
	var page googleInstanceInventoryPage
	if decodeNetworkProviderJSON(raw, &page) != nil || len(page.Unreachables) != 0 {
		return false
	}
	var tree map[string]any
	if json.Unmarshal(raw, &tree) != nil || tree == nil || !validGoogleInstanceInventoryKeys(tree) {
		return false
	}
	for key := range tree {
		if key != "items" && key != "nextPageToken" && key != "warning" && key != "unreachables" {
			return false
		}
	}
	count := 0
	for scope, group := range page.Items {
		if group == nil {
			return false
		}
		// The legacy project-wide command includes empty regional/global/AI
		// scopes. Non-zonal records cannot prove absence under
		// the existing cleanup validator; never omit them or filter them out.
		if scope == "global" {
			if len(group.Instances) != 0 || group.Warning == nil || group.Warning.Code != "NO_RESULTS_ON_PAGE" {
				return false
			}
		} else {
			parts := strings.Split(scope, "/")
			if len(parts) != 2 || (parts[0] != "zones" && parts[0] != "regions") || !networkNamePattern.MatchString(parts[1]) {
				return false
			}
		}
		if group.Warning != nil && (group.Warning.Code != "NO_RESULTS_ON_PAGE" || len(group.Instances) != 0) {
			return false
		}
		for _, item := range group.Instances {
			if item == nil || !validGoogleInstanceInventoryItem(*item, project, scope) {
				return false
			}
			count++
		}
	}
	return page.Warning == nil || (page.Warning.Code == "NO_RESULTS_ON_PAGE" && count == 0)
}

// encoding/json accepts case-insensitive field names, whereas the generated
// protobuf decoder can discard them. Reject that mismatch before decoding can
// turn a nonempty inventory into apparent absence.
func validGoogleInstanceInventoryKeys(value any) bool {
	if value == nil {
		return false
	}
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			switch key {
			case "items", "nextPageToken", "warning", "unreachables", "instances", "id", "name", "zone", "code":
			default:
				parts := strings.Split(key, "/")
				if key != "global" && (len(parts) != 2 || (parts[0] != "zones" && parts[0] != "regions") || !networkNamePattern.MatchString(parts[1])) {
					return false
				}
			}
			if !validGoogleInstanceInventoryKeys(child) {
				return false
			}
		}
	case []any:
		for _, child := range v {
			if !validGoogleInstanceInventoryKeys(child) {
				return false
			}
		}
	}
	return true
}

// Buffer and validate the exact projection before the generated protobuf
// decoder can discard unknown fields or normalize missing/ambiguous data.
// The byte allowance is shared across every page of one observation.
type googleInstanceInventoryHTTP struct {
	base    http.RoundTripper
	project string
	name    string
	bytes   int64
}

func (t *googleInstanceInventoryHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	invalid := errors.New("google instance inventory transport rejected")
	if request == nil || request.URL == nil || request.URL.Scheme != "https" || request.URL.Host != "compute.googleapis.com" || request.URL.User != nil || request.URL.Fragment != "" ||
		request.URL.EscapedPath() != "/compute/v1/projects/"+t.project+"/aggregated/instances" || request.Method != http.MethodGet || (request.Host != "" && request.Host != request.URL.Host) || request.Context().Err() != nil || (request.Body != nil && request.Body != http.NoBody) || request.Header.Get("If-None-Match") != "" {
		return nil, invalid
	}
	query := request.URL.Query()
	if (t.name != "" && (!networkNamePattern.MatchString(t.name) || query.Get("filter") != googleInstanceAbsenceFilter(t.name))) || (t.name == "" && query.Has("filter")) {
		return nil, invalid
	}
	if query.Get("maxResults") != "500" || query.Get("includeAllScopes") != "true" {
		return nil, invalid
	}
	for key, values := range query {
		if len(values) != 1 || (key != "maxResults" && key != "pageToken" && key != "includeAllScopes" && (key != "filter" || t.name == "")) {
			return nil, invalid
		}
	}
	projected := request.Clone(request.Context())
	query.Set("fields", googleInstanceInventoryProjection)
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
	if response.StatusCode >= 200 && response.StatusCode < 300 && !validGoogleInstanceInventoryPage(raw, t.project) {
		return nil, invalid
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
