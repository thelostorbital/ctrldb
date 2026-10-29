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

const googleNamedFirewallsProjection = "items(id,name,selfLink,network,direction,disabled,priority,description,sourceRanges,sourceTags,targetTags,destinationRanges,sourceServiceAccounts,targetServiceAccounts,allowed(IPProtocol,ports),denied(IPProtocol,ports),logConfig/enable),nextPageToken,warning(code)"

type googleNamedFirewallKind uint8

const (
	googleNamedFirewallObservation googleNamedFirewallKind = iota
	googleNamedFirewallApplicationAbsence
	googleNamedFirewallAdministrativeAbsence
)

func (k googleNamedFirewallKind) fields() string {
	switch k {
	case googleNamedFirewallObservation:
		return googleNamedFirewallsProjection
	case googleNamedFirewallApplicationAbsence:
		return "items(id,name),nextPageToken,warning(code)"
	case googleNamedFirewallAdministrativeAbsence:
		return "items(id,name,selfLink),nextPageToken,warning(code)"
	default:
		return ""
	}
}

func (c *ReadClient) readApplicationFirewallAbsence(ctx context.Context, common commandContext, name string) ([]byte, error) {
	return c.readFirewallAbsenceProjection(ctx, common, name, googleNamedFirewallApplicationAbsence)
}

func (c *ReadClient) readAdministrativeFirewallAbsence(ctx context.Context, common commandContext, name string) ([]byte, error) {
	return c.readFirewallAbsenceProjection(ctx, common, name, googleNamedFirewallAdministrativeAbsence)
}

func (c *ReadClient) readFirewallAbsenceProjection(ctx context.Context, common commandContext, name string, kind googleNamedFirewallKind) ([]byte, error) {
	source, fields := "application firewall absence", "id,name"
	if kind == googleNamedFirewallAdministrativeAbsence {
		source, fields = "administrative firewall absence", "id,name,selfLink"
	}
	failure := &ReadError{kind: ReadFailureProcess, source: source}
	if kind != googleNamedFirewallApplicationAbsence && kind != googleNamedFirewallAdministrativeAbsence {
		return nil, failure
	}
	target := googleNamedFirewallTarget{Identity: googleIdentityTarget{common.account, common.project, common.projectNumber}, Name: name, Kind: kind}
	if c == nil || ctx == nil || ctx.Err() != nil || !target.valid() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, failure
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
	defer cancel()
	if c.googleIdentity == nil {
		return c.run(bounded, source, globalArguments(common, "compute", "firewall-rules", "list", exactNameFilter(name), "--format=json("+fields+")"))
	}
	raw, err := c.googleIdentity.namedFirewalls(bounded, target)
	if err != nil {
		return nil, failure
	}
	return raw, nil
}

func googleNamedFirewallsFailure() error {
	return &ReadError{kind: ReadFailureSchema, source: "firewall observation"}
}

type googleNamedFirewallsProcessError struct{ error }

func (e *googleNamedFirewallsProcessError) Unwrap() error { return e.error }

type googleNamedFirewallTarget struct {
	Identity googleIdentityTarget
	Name     string
	Kind     googleNamedFirewallKind
}

func (t googleNamedFirewallTarget) valid() bool {
	return t.Kind.fields() != "" && iamProjectIDPattern.MatchString(t.Identity.Project) && validNetworkID(t.Identity.ProjectNumber) && networkNamePattern.MatchString(t.Name)
}
func googleNamedFirewallsFilter(name string) string {
	escaped := strings.ReplaceAll(regexp.QuoteMeta(name), "-", `\-`)
	return `name eq ".*\b` + escaped + `\b.*"`
}
func (r *googleIdentityReader) namedFirewalls(ctx context.Context, target googleNamedFirewallTarget) ([]byte, error) {
	if !target.valid() {
		return nil, googleNamedFirewallsFailure()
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
	transport := &googleNamedFirewallsHTTP{base: r.base, project: identity.Project, name: target.Name, kind: target.Kind}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, googleNamedFirewallsFailure()
	}
	httpClient.Transport = googleReadContextHTTP{ctx: ctx, base: httpClient.Transport}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	opts := []option.ClientOption{option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger)}
	filter := googleNamedFirewallsFilter(target.Name)
	noRetry := gax.WithRetry(func() gax.Retryer { return nil })
	client, err := compute.NewFirewallsRESTClient(ctx, opts...)
	if err != nil {
		return nil, googleNamedFirewallsFailure()
	}
	defer client.Close()
	pages := client.List(ctx, &computepb.ListFirewallsRequest{Project: identity.Project, Filter: &filter}, noRetry)

	seenTokens := map[string]bool{"": true}
	values := make([]json.RawMessage, 0)
	token := ""
	for {
		transport.receivedEvidence = false
		items, next, err := pages.InternalFetch(500, token)
		if err != nil || ctx.Err() != nil || len(items) != len(transport.items) {
			if !transport.receivedEvidence || ctx.Err() != nil {
				return nil, &googleNamedFirewallsProcessError{googleNamedFirewallsFailure()}
			}
			return nil, googleNamedFirewallsFailure()
		}
		// Preserve every returned row for the unchanged domain identity/fingerprint parser.
		// Canonicalize projected keys as the gcloud JSON printer does; retain exact
		// uint64 JSON strings and omitted fields instead of protobuf defaults.
		values = append(values, transport.items...)
		if next == "" {
			break
		}
		if seenTokens[next] {
			return nil, googleNamedFirewallsFailure()
		}
		seenTokens[next] = true
		token = next
	}
	raw, err := json.Marshal(values)
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, googleNamedFirewallsFailure()
	}
	return raw, nil
}

type googleNamedFirewallsHTTP struct {
	receivedEvidence bool
	base             http.RoundTripper
	project          string
	name             string
	kind             googleNamedFirewallKind
	items            []json.RawMessage
	bytes            int64
}

func (t *googleNamedFirewallsHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	invalid := errors.New("Google named firewalls transport rejected")
	if t.kind.fields() == "" || request == nil || request.URL == nil || request.URL.Scheme != "https" || request.URL.Host != "compute.googleapis.com" || request.URL.User != nil || request.URL.Fragment != "" ||
		request.URL.EscapedPath() != "/compute/v1/projects/"+t.project+"/global/firewalls" || request.Method != http.MethodGet || (request.Host != "" && request.Host != request.URL.Host) || request.Context().Err() != nil || (request.Body != nil && request.Body != http.NoBody) || request.Header.Get("If-None-Match") != "" {
		return nil, invalid
	}
	query := request.URL.Query()
	if query.Get("maxResults") != "500" || query.Get("filter") != googleNamedFirewallsFilter(t.name) {
		return nil, invalid
	}
	for key, values := range query {
		if len(values) != 1 || (key != "maxResults" && key != "pageToken" && key != "filter") {
			return nil, invalid
		}
	}
	projected := request.Clone(request.Context())
	query.Set("fields", t.kind.fields())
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
			if !googleNamedFirewallProjection(item, fields) || !t.kind.acceptsFields(fields) {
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

func googleNamedFirewallProjection(raw []byte, fields map[string]json.RawMessage) bool {
	var typed firewallListWire
	if decodeNetworkProviderJSON(raw, &typed) != nil {
		return false
	}
	for key, value := range fields {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return false
		}
		switch key {
		case "id", "name", "selfLink", "network", "direction", "disabled", "priority", "description", "sourceRanges", "sourceTags", "targetTags", "destinationRanges", "sourceServiceAccounts", "targetServiceAccounts":
		case "allowed", "denied":
			var tuples []map[string]json.RawMessage
			if json.Unmarshal(value, &tuples) != nil {
				return false
			}
			for _, tuple := range tuples {
				if tuple == nil {
					return false
				}
				for key, value := range tuple {
					if (key != "IPProtocol" && key != "ports") || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
						return false
					}
				}
			}
		case "logConfig":
			var config map[string]json.RawMessage
			if json.Unmarshal(value, &config) != nil {
				return false
			}
			for key, value := range config {
				if key != "enable" || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}

func (k googleNamedFirewallKind) acceptsFields(fields map[string]json.RawMessage) bool {
	if k == googleNamedFirewallObservation {
		return true
	}
	if k != googleNamedFirewallApplicationAbsence && k != googleNamedFirewallAdministrativeAbsence {
		return false
	}
	for key := range fields {
		if key != "id" && key != "name" && (k != googleNamedFirewallAdministrativeAbsence || key != "selfLink") {
			return false
		}
	}
	return true
}
