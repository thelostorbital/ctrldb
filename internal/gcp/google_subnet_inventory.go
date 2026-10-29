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

const googleSubnetInventoryProjection = "items/*(subnetworks(id,name,region),warning(code)),nextPageToken,warning(code),unreachables"

func googleSubnetInventoryFailure() error {
	return &ReadError{kind: ReadFailureSchema, source: "numeric subnet inventory"}
}

func (c *ReadClient) readCompleteSubnetInventory(ctx context.Context, common commandContext) ([]byte, error) {
	target := googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}
	if c == nil || ctx == nil || ctx.Err() != nil || !accountPattern.MatchString(target.Account) || !iamProjectIDPattern.MatchString(target.Project) || !validNetworkID(target.ProjectNumber) || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, googleSubnetInventoryFailure()
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
	defer cancel()
	if c.googleIdentity == nil {
		return c.run(bounded, "numeric subnet deletion project inventory", globalArguments(common, "compute", "networks", "subnets", "list", "--format=json(id,name,region)"))
	}
	return c.googleIdentity.subnetInventory(bounded, target)
}

func (r *googleIdentityReader) subnetInventory(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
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
	transport := &googleSubnetInventoryHTTP{base: r.base, project: identity.Project}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, googleSubnetInventoryFailure()
	}
	httpClient.Transport = googleReadContextHTTP{ctx: ctx, base: httpClient.Transport}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := compute.NewSubnetworksRESTClient(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, googleSubnetInventoryFailure()
	}
	defer func() { _ = client.Close() }()
	// No filter, partial-success opt-in, default retry, or new timeout. Every
	// page belongs to the same verified project and caller-bounded operation.
	pages := client.AggregatedList(ctx, &computepb.AggregatedListSubnetworksRequest{Project: identity.Project}, gax.WithRetry(func() gax.Retryer { return nil }))
	seenTokens := map[string]bool{"": true}
	seenSubnets := map[string]bool{}
	seenIDs := map[string]bool{}
	values := make([]subnetAbsenceWire, 0)
	token := ""
	for {
		items, next, err := pages.InternalFetch(500, token)
		if err != nil || ctx.Err() != nil {
			return nil, googleSubnetInventoryFailure()
		}
		for _, scope := range items {
			if scope.Value == nil {
				return nil, googleSubnetInventoryFailure()
			}
			for _, item := range scope.Value.GetSubnetworks() {
				if item == nil {
					return nil, googleSubnetInventoryFailure()
				}
				value := subnetAbsenceWire{ID: strconv.FormatUint(item.GetId(), 10), Name: item.GetName(), Region: item.GetRegion()}
				key := scope.Key + "/" + value.Name
				if !validGoogleSubnetInventoryItem(value, identity.Project, scope.Key) || seenSubnets[key] || seenIDs[value.ID] {
					return nil, googleSubnetInventoryFailure()
				}
				seenSubnets[key], seenIDs[value.ID] = true, true
				values = append(values, value)
			}
		}
		if next == "" {
			break
		}
		if seenTokens[next] {
			return nil, googleSubnetInventoryFailure()
		}
		seenTokens[next] = true
		token = next
	}
	raw, err := json.MarshalIndent(values, "", "  ")
	raw = append(raw, '\n')
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, googleSubnetInventoryFailure()
	}
	return raw, nil
}

func validGoogleSubnetInventoryItem(value subnetAbsenceWire, project, scope string) bool {
	region, ok := normalizeComputeLocation(value.Region, project, "regions")
	return ok && scope == "regions/"+region && validNetworkID(value.ID) && networkNamePattern.MatchString(value.Name)
}

type googleSubnetInventoryScope struct {
	Subnetworks []*subnetAbsenceWire `json:"subnetworks"`
	Warning     *googleSubnetWarning `json:"warning"`
}

type googleSubnetInventoryPage struct {
	Items         map[string]*googleSubnetInventoryScope `json:"items"`
	NextPageToken string                                 `json:"nextPageToken"`
	Warning       *googleSubnetWarning                   `json:"warning"`
	Unreachables  []string                               `json:"unreachables"`
}

func validGoogleSubnetInventoryPage(raw []byte, project string) bool {
	var page googleSubnetInventoryPage
	if decodeNetworkProviderJSON(raw, &page) != nil || len(page.Unreachables) != 0 {
		return false
	}
	var tree map[string]any
	if json.Unmarshal(raw, &tree) != nil || tree == nil || !validGoogleSubnetInventoryKeys(tree) {
		return false
	}
	for key := range tree {
		if key != "items" && key != "nextPageToken" && key != "warning" && key != "unreachables" {
			return false
		}
	}
	count := 0
	for scope, group := range page.Items {
		region := strings.TrimPrefix(scope, "regions/")
		if scope != "regions/"+region || !networkRegionPattern.MatchString(region) || group == nil {
			return false
		}
		if group.Warning != nil && (group.Warning.Code != "NO_RESULTS_ON_PAGE" || len(group.Subnetworks) != 0) {
			return false
		}
		for _, item := range group.Subnetworks {
			if item == nil || !validGoogleSubnetInventoryItem(*item, project, scope) {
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
func validGoogleSubnetInventoryKeys(value any) bool {
	if value == nil {
		return false
	}
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			switch key {
			case "items", "nextPageToken", "warning", "unreachables", "subnetworks", "id", "name", "region", "code":
			default:
				region := strings.TrimPrefix(key, "regions/")
				if key != "regions/"+region || !networkRegionPattern.MatchString(region) {
					return false
				}
			}
			if !validGoogleSubnetInventoryKeys(child) {
				return false
			}
		}
	case []any:
		for _, child := range v {
			if !validGoogleSubnetInventoryKeys(child) {
				return false
			}
		}
	}
	return true
}

// Buffer and validate the exact projection before the generated protobuf
// decoder can discard unknown fields or normalize missing/ambiguous data.
// The byte allowance is shared across every page of one observation.
type googleSubnetInventoryHTTP struct {
	base    http.RoundTripper
	project string
	bytes   int64
}

func (t *googleSubnetInventoryHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	invalid := errors.New("Google subnet inventory transport rejected")
	if request == nil || request.URL == nil || request.URL.Scheme != "https" || request.URL.Host != "compute.googleapis.com" || request.URL.User != nil || request.URL.Fragment != "" ||
		request.URL.EscapedPath() != "/compute/v1/projects/"+t.project+"/aggregated/subnetworks" || request.Method != http.MethodGet || (request.Host != "" && request.Host != request.URL.Host) || request.Context().Err() != nil || (request.Body != nil && request.Body != http.NoBody) || request.Header.Get("If-None-Match") != "" {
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
	query.Set("fields", googleSubnetInventoryProjection)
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
	if response.StatusCode >= 200 && response.StatusCode < 300 && !validGoogleSubnetInventoryPage(raw, t.project) {
		return nil, invalid
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
