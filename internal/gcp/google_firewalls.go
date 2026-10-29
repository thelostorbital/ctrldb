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

const googleFirewallsProjection = "items(name,selfLink,direction,disabled,sourceRanges,allowed(IPProtocol,ports)),nextPageToken,warning(code)"

func googleFirewallsFailure() error {
	return &ReadError{kind: ReadFailureSchema, source: schemaFirewalls}
}

func (c *ReadClient) googleFirewalls(ctx context.Context, common commandContext) ([]byte, error) {
	if c.googleIdentity == nil {
		return c.run(ctx, schemaFirewalls, globalArguments(common, "compute", "firewall-rules", "list", "--format=json(name,selfLink,direction,disabled,sourceRanges,allowed[].IPProtocol,allowed[].ports)"))
	}
	if ctx == nil || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, googleFirewallsFailure()
	}
	target := googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}
	result, err := c.reusedReadFor(ctx, "google-firewalls", target, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.firewalls(bounded, target)
		return runner.Result{Stdout: raw}, err
	})
	return result.Stdout, err
}

func (r *googleIdentityReader) firewalls(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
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
	transport := &googleFirewallsHTTP{base: r.base, project: identity.Project}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, googleFirewallsFailure()
	}
	httpClient.Transport = googleReadContextHTTP{ctx: ctx, base: httpClient.Transport}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := compute.NewFirewallsRESTClient(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, googleFirewallsFailure()
	}
	defer func() { _ = client.Close() }()
	// No filter, partial-success opt-in, default retry, or new timeout. Every
	// page belongs to the same verified project and caller-bounded operation.
	pages := client.List(ctx, &computepb.ListFirewallsRequest{Project: identity.Project}, gax.WithRetry(func() gax.Retryer { return nil }))
	seenTokens := map[string]bool{"": true}
	seenFirewalls := map[string]bool{}
	values := make([]firewallWire, 0)
	token := ""
	for {
		items, next, err := pages.InternalFetch(500, token)
		if err != nil || ctx.Err() != nil {
			return nil, googleFirewallsFailure()
		}
		for _, item := range items {
			if item == nil || seenFirewalls[item.GetName()] {
				return nil, googleFirewallsFailure()
			}
			value := firewallWire{Name: item.GetName(), SelfLink: item.GetSelfLink(), Direction: item.GetDirection(), Disabled: item.GetDisabled(), SourceRanges: append([]string(nil), item.GetSourceRanges()...)}
			for _, allowed := range item.GetAllowed() {
				if allowed == nil {
					return nil, googleFirewallsFailure()
				}
				value.Allowed = append(value.Allowed, allowedWire{IPProtocol: allowed.GetIPProtocol(), Ports: append([]string(nil), allowed.GetPorts()...)})
			}
			if !validGoogleFirewall(value, identity.Project) {
				return nil, googleFirewallsFailure()
			}
			seenFirewalls[value.Name] = true
			values = append(values, value)
		}
		if next == "" {
			break
		}
		if seenTokens[next] {
			return nil, googleFirewallsFailure()
		}
		seenTokens[next] = true
		token = next
	}
	raw, err := json.Marshal(values)
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, googleFirewallsFailure()
	}
	return raw, nil
}

func validGoogleFirewall(value firewallWire, project string) bool {
	return (value.Direction == "INGRESS" || value.Direction == "EGRESS") && networkNamePattern.MatchString(value.Name) && computeSelfLinkMatches(value.SelfLink, "projects/"+project+"/global/firewalls/"+value.Name)
}

// Buffer and validate the exact projection before the generated protobuf
// decoder can discard unknown fields or normalize missing/ambiguous data.
// The byte allowance is shared across every page of one observation.
type googleFirewallsHTTP struct {
	base    http.RoundTripper
	project string
	bytes   int64
}

func (t *googleFirewallsHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	invalid := errors.New("Google firewalls transport rejected")
	if request == nil || request.URL == nil || request.URL.Scheme != "https" || request.URL.Host != "compute.googleapis.com" || request.URL.User != nil || request.URL.Fragment != "" ||
		request.URL.EscapedPath() != "/compute/v1/projects/"+t.project+"/global/firewalls" || request.Method != http.MethodGet || (request.Host != "" && request.Host != request.URL.Host) || request.Context().Err() != nil {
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
	query.Set("fields", googleFirewallsProjection)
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
			Items         []*firewallWire `json:"items"`
			NextPageToken string          `json:"nextPageToken"`
			Warning       *struct {
				Code string `json:"code"`
			} `json:"warning"`
		}
		if decodeVersionJSON(raw, &page) != nil {
			return nil, invalid
		}
		var tree any
		if json.Unmarshal(raw, &tree) != nil || !googleFirewallProjectionKeys(tree) {
			return nil, invalid
		}
		if page.Warning != nil && (page.Warning.Code != "NO_RESULTS_ON_PAGE" || len(page.Items) != 0) {
			return nil, invalid
		}
		for _, item := range page.Items {
			if item == nil || !validGoogleFirewall(*item, t.project) {
				return nil, invalid
			}
		}
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}

// Explicit null and aliased keys cannot become omitted provider defaults.
// The typed decoder still enforces the schema and duplicate/value checks.
func googleFirewallProjectionKeys(value any) bool {
	if value == nil {
		return false
	}
	switch v := value.(type) {
	case map[string]any:
		for key, field := range v {
			switch key {
			case "items", "nextPageToken", "warning", "code", "name", "selfLink", "direction", "disabled", "sourceRanges", "allowed", "IPProtocol", "ports":
			default:
				return false
			}
			if !googleFirewallProjectionKeys(field) {
				return false
			}
		}
	case []any:
		for _, field := range v {
			if !googleFirewallProjectionKeys(field) {
				return false
			}
		}
	}
	return true
}
