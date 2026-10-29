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
	"net/netip"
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

const googleSubnetsProjection = "items/*(subnetworks(name,region,ipCidrRange,secondaryIpRanges(ipCidrRange),selfLink),warning(code)),nextPageToken,warning(code),unreachables"

type googleSubnetsProcessError struct{ error }

func (e *googleSubnetsProcessError) Unwrap() error { return e.error }

func googleSubnetsFailure() error {
	return &ReadError{kind: ReadFailureSchema, source: schemaSubnets}
}

func (c *ReadClient) googleSubnets(ctx context.Context, common commandContext) ([]byte, error) {
	if c.googleIdentity == nil {
		return c.run(ctx, schemaSubnets, globalArguments(common, "compute", "networks", "subnets", "list", "--format=json(name,region,ipCidrRange,secondaryIpRanges[].ipCidrRange,selfLink)"))
	}
	if ctx == nil || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, googleSubnetsFailure()
	}
	target := googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}
	result, err := c.reusedReadFor(ctx, "google-subnets", target, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.subnets(bounded, target)
		return runner.Result{Stdout: raw}, err
	})
	// Existing ReadClient callers retain their original concrete error type.
	// The marker is private provenance for NetworkClient's process/schema mapping.
	var process *googleSubnetsProcessError
	if errors.As(err, &process) {
		err = process.error
	}
	return result.Stdout, err
}

func (r *googleIdentityReader) subnets(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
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
	transport := &googleSubnetsHTTP{base: r.base, project: identity.Project}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, googleSubnetsFailure()
	}
	httpClient.Transport = googleReadContextHTTP{ctx: ctx, base: httpClient.Transport}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := compute.NewSubnetworksRESTClient(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, googleSubnetsFailure()
	}
	defer client.Close()
	// No filter, partial-success opt-in, default retry, or new timeout. Every
	// page belongs to the same verified project and caller-bounded operation.
	pages := client.AggregatedList(ctx, &computepb.AggregatedListSubnetworksRequest{Project: identity.Project}, gax.WithRetry(func() gax.Retryer { return nil }))
	seenTokens := map[string]bool{"": true}
	seenSubnets := map[string]bool{}
	values := make([]subnetWire, 0)
	token := ""
	for {
		transport.receivedEvidence = false
		items, next, err := pages.InternalFetch(500, token)
		if err != nil || ctx.Err() != nil {
			if !transport.receivedEvidence || ctx.Err() != nil {
				return nil, &googleSubnetsProcessError{googleSubnetsFailure()}
			}
			return nil, googleSubnetsFailure()
		}
		for _, scope := range items {
			if scope.Value == nil {
				return nil, googleSubnetsFailure()
			}
			for _, item := range scope.Value.GetSubnetworks() {
				if item == nil {
					return nil, googleSubnetsFailure()
				}
				value := subnetWire{Name: item.GetName(), Region: item.GetRegion(), IPCIDRRange: item.GetIpCidrRange(), SelfLink: item.GetSelfLink()}
				// A missing repeated field is an empty set, never JSON null.
				// Preparation canonicalization accepts omitted/empty ranges
				// but deliberately rejects null provider evidence.
				value.SecondaryIPRanges = []struct {
					IPCIDRRange string `json:"ipCidrRange"`
				}{}
				for _, secondary := range item.GetSecondaryIpRanges() {
					if secondary == nil {
						return nil, googleSubnetsFailure()
					}
					value.SecondaryIPRanges = append(value.SecondaryIPRanges, struct {
						IPCIDRRange string `json:"ipCidrRange"`
					}{secondary.GetIpCidrRange()})
				}
				key := scope.Key + "/" + value.Name
				if seenSubnets[key] || !validGoogleSubnet(value, identity.Project, scope.Key) {
					return nil, googleSubnetsFailure()
				}
				seenSubnets[key] = true
				values = append(values, value)
			}
		}
		if next == "" {
			break
		}
		if seenTokens[next] {
			return nil, googleSubnetsFailure()
		}
		seenTokens[next] = true
		token = next
	}
	raw, err := json.Marshal(values)
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, googleSubnetsFailure()
	}
	return raw, nil
}

func validGoogleSubnet(value subnetWire, project, scope string) bool {
	region, ok := normalizeComputeLocation(value.Region, project, "regions")
	if !ok || scope != "regions/"+region || !networkNamePattern.MatchString(value.Name) ||
		!computeSelfLinkMatches(value.Region, "projects/"+project+"/regions/"+region) ||
		!computeSelfLinkMatches(value.SelfLink, "projects/"+project+"/regions/"+region+"/subnetworks/"+value.Name) {
		return false
	}
	seen := map[string]bool{}
	ranges := []string{value.IPCIDRRange}
	for _, secondary := range value.SecondaryIPRanges {
		ranges = append(ranges, secondary.IPCIDRRange)
	}
	for _, cidr := range ranges {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil || prefix != prefix.Masked() || seen[cidr] {
			return false
		}
		seen[cidr] = true
	}
	return true
}

type googleSubnetWarning struct {
	Code string `json:"code"`
}
type googleSubnetScope struct {
	Subnetworks []*subnetWire        `json:"subnetworks"`
	Warning     *googleSubnetWarning `json:"warning"`
}
type googleSubnetPage struct {
	Items         map[string]*googleSubnetScope `json:"items"`
	NextPageToken string                        `json:"nextPageToken"`
	Warning       *googleSubnetWarning          `json:"warning"`
	Unreachables  []string                      `json:"unreachables"`
}

func validGoogleSubnetPage(raw []byte, project string) bool {
	var page googleSubnetPage
	if decodeNetworkProviderJSON(raw, &page) != nil || len(page.Unreachables) != 0 {
		return false
	}
	// Neither null nor case-mismatched fields may become absent evidence when
	// the generated protobuf decoder normalizes or discards provider fields.
	var tree any
	if json.Unmarshal(raw, &tree) != nil || !validGoogleSubnetProjectionKeys(tree) {
		return false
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
			if item == nil || !validGoogleSubnet(*item, project, scope) {
				return false
			}
			count++
		}
	}
	return page.Warning == nil || (page.Warning.Code == "NO_RESULTS_ON_PAGE" && count == 0)
}

func validGoogleSubnetProjectionKeys(value any) bool {
	if value == nil {
		return false
	}
	switch v := value.(type) {
	case map[string]any:
		for key, field := range v {
			switch key {
			case "items", "nextPageToken", "warning", "code", "unreachables", "subnetworks", "name", "region", "ipCidrRange", "secondaryIpRanges", "selfLink":
			default:
				region := strings.TrimPrefix(key, "regions/")
				if key != "regions/"+region || !networkRegionPattern.MatchString(region) {
					return false
				}
			}
			if !validGoogleSubnetProjectionKeys(field) {
				return false
			}
		}
	case []any:
		for _, field := range v {
			if !validGoogleSubnetProjectionKeys(field) {
				return false
			}
		}
	}
	return true
}

// Buffer and validate the exact projection before the generated protobuf
// decoder can discard unknown fields or normalize missing/ambiguous data.
// The byte allowance is shared across every page of one observation.
type googleSubnetsHTTP struct {
	receivedEvidence bool
	base             http.RoundTripper
	project          string
	bytes            int64
}

func (t *googleSubnetsHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	invalid := errors.New("Google subnets transport rejected")
	if request == nil || request.URL == nil || request.URL.Scheme != "https" || request.URL.Host != "compute.googleapis.com" || request.URL.User != nil || request.URL.Fragment != "" ||
		request.URL.EscapedPath() != "/compute/v1/projects/"+t.project+"/aggregated/subnetworks" || request.Method != http.MethodGet || (request.Host != "" && request.Host != request.URL.Host) || request.Context().Err() != nil {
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
	query.Set("fields", googleSubnetsProjection)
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
		t.receivedEvidence = true
		if !validGoogleSubnetPage(raw, t.project) {
			return nil, invalid
		}
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
