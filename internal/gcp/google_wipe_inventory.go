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
	"google.golang.org/api/option"
)

// The exact fields the SDK projections printed (run_inventory.go), selected
// on the provider side so no other resource field reaches the decoder.
var googleWipeProjections = map[string]string{
	"instances": "items/*(instances(name,id,zone,creationTimestamp,labels,disks(source)),warning(code)),nextPageToken,warning(code),unreachables",
	"disks":     "items/*(disks(name,id,zone,region,creationTimestamp,labels,users),warning(code)),nextPageToken,warning(code),unreachables",
	"firewalls": "items(name,id,creationTimestamp,description),nextPageToken,warning(code)",
}

const googleWipePageSize = 500

var errGoogleWipeInventory = errors.New("google wipe inventory refused or incomplete")

// googleWipeInventory observes the wipe inventory through official clients.
// It replaces the six SDK listings before dispatch and never falls back.
func (client *RunClient) googleWipeInventory(ctx context.Context) (wipeInventoryPayload, error) {
	if client.commandTimeout <= 0 || client.commandTimeout > runCommandTimeout {
		return wipeInventoryPayload{}, runError(RunFailureInvalid, "inventory options")
	}
	bounded, cancel := context.WithTimeout(ctx, client.commandTimeout)
	defer cancel()
	target := googleIdentityTarget{Account: client.account, Project: client.project}
	r := client.googleIdentity
	payload := wipeInventoryPayload{Project: client.project}
	for _, list := range []struct {
		kind, source string
		out          any
	}{{"instances", schemaWipeInstances, &payload.Instances}, {"disks", schemaWipeDisks, &payload.Disks}, {"firewalls", schemaWipeFirewalls, &payload.Firewalls}} {
		if err := r.wipeComputeList(bounded, target, list.kind, list.out); err != nil || bounded.Err() != nil {
			return wipeInventoryPayload{}, runError(RunFailureInventoryRead, list.source)
		}
	}
	// The kinds the wipe must refuse reuse the existing name readers, whose
	// name/location/selfLink output the SDK projections already parsed.
	for _, list := range []struct {
		read   func(context.Context, googleIdentityTarget) ([]byte, error)
		source string
		out    any
	}{{r.snapshots, schemaWipeSnapshots, &payload.Snapshots}, {r.addresses, schemaWipeAddresses, &payload.Addresses}, {r.resourcePolicies, schemaWipeResourcePolicy, &payload.ResourcePolicies}} {
		raw, err := list.read(bounded, target)
		if err != nil || bounded.Err() != nil {
			return wipeInventoryPayload{}, runError(RunFailureInventoryRead, list.source)
		}
		if decodeNetworkProviderJSON(raw, list.out) != nil {
			return wipeInventoryPayload{}, runError(RunFailureSchema, list.source)
		}
	}
	return payload, nil
}

// wipeComputeList pages one listing under the verified identity. A partial
// aggregated result (an unreachable scope or any warning other than an empty
// scope) fails the listing, as the SDK's stderr warning failed the command.
func (r *googleIdentityReader) wipeComputeList(ctx context.Context, target googleIdentityTarget, kind string, out any) error {
	creds, err := r.identityCredentials(ctx, target)
	if err != nil {
		return err
	}
	defer r.closeIdle()
	identity, err := r.readWithCredentials(ctx, target, creds)
	if err != nil {
		return err
	}
	path := "/compute/v1/projects/" + identity.Project + "/aggregated/" + kind
	if kind == "firewalls" {
		path = "/compute/v1/projects/" + identity.Project + "/global/firewalls"
	}
	transport := &googleWipeComputeHTTP{base: r.base, path: path, fields: googleWipeProjections[kind]}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	hc, err := httptransport.NewClient(&httptransport.Options{
		Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:     http.Header{"X-Goog-User-Project": []string{identity.Project}}, DisableTelemetry: true,
		UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return errGoogleWipeInventory
	}
	hc.Transport = googleReadContextHTTP{ctx: ctx, base: hc.Transport}
	hc.Timeout = 30 * time.Second
	hc.CheckRedirect = noGoogleIdentityRedirect
	options := []option.ClientOption{option.WithHTTPClient(hc), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger)}
	noRetry := gax.WithRetry(func() gax.Retryer { return nil })
	var fetch func(token string) (string, error)
	switch kind {
	case "instances":
		c, err := compute.NewInstancesRESTClient(ctx, options...)
		if err != nil {
			return errGoogleWipeInventory
		}
		defer func() { _ = c.Close() }()
		it := c.AggregatedList(ctx, &computepb.AggregatedListInstancesRequest{Project: identity.Project}, noRetry)
		fetch = func(token string) (string, error) {
			_, next, err := it.InternalFetch(googleWipePageSize, token)
			return next, err
		}
	case "disks":
		c, err := compute.NewDisksRESTClient(ctx, options...)
		if err != nil {
			return errGoogleWipeInventory
		}
		defer func() { _ = c.Close() }()
		it := c.AggregatedList(ctx, &computepb.AggregatedListDisksRequest{Project: identity.Project}, noRetry)
		fetch = func(token string) (string, error) {
			_, next, err := it.InternalFetch(googleWipePageSize, token)
			return next, err
		}
	case "firewalls":
		c, err := compute.NewFirewallsRESTClient(ctx, options...)
		if err != nil {
			return errGoogleWipeInventory
		}
		defer func() { _ = c.Close() }()
		it := c.List(ctx, &computepb.ListFirewallsRequest{Project: identity.Project}, noRetry)
		fetch = func(token string) (string, error) {
			_, next, err := it.InternalFetch(googleWipePageSize, token)
			return next, err
		}
	default:
		return errGoogleWipeInventory
	}
	items := []json.RawMessage{}
	seen := map[string]bool{"": true}
	token := ""
	for {
		transport.raw = nil
		next, err := fetch(token)
		if err != nil || ctx.Err() != nil || transport.raw == nil {
			return errGoogleWipeInventory
		}
		page, pageNext, err := googleWipePage(transport.raw, kind)
		if err != nil || pageNext != next {
			return errGoogleWipeInventory
		}
		items = append(items, page...)
		if next == "" {
			break
		}
		if seen[next] || len(next) > 4096 {
			return errGoogleWipeInventory
		}
		seen[next] = true
		token = next
	}
	raw, err := json.Marshal(items)
	if err != nil || decodeNetworkProviderJSON(raw, out) != nil {
		return errGoogleWipeInventory
	}
	return nil
}

// googleWipePage returns the projected items of one page and its token.
func googleWipePage(raw []byte, kind string) ([]json.RawMessage, string, error) {
	var page map[string]json.RawMessage
	if decodeVersionJSON(raw, &page) != nil {
		return nil, "", errGoogleWipeInventory
	}
	var next string
	items := []json.RawMessage{}
	for key, value := range page {
		switch key {
		case "nextPageToken":
			if json.Unmarshal(value, &next) != nil || next == "" {
				return nil, "", errGoogleWipeInventory
			}
		case "unreachables":
			var unreachable []string
			if kind == "firewalls" || json.Unmarshal(value, &unreachable) != nil || len(unreachable) != 0 {
				return nil, "", errGoogleWipeInventory
			}
		case "items":
			if kind == "firewalls" {
				if json.Unmarshal(value, &items) != nil {
					return nil, "", errGoogleWipeInventory
				}
				continue
			}
			var scopes map[string]map[string]json.RawMessage
			if json.Unmarshal(value, &scopes) != nil {
				return nil, "", errGoogleWipeInventory
			}
			for _, scope := range scopes {
				for field, content := range scope {
					switch field {
					case kind:
						var scoped []json.RawMessage
						if json.Unmarshal(content, &scoped) != nil {
							return nil, "", errGoogleWipeInventory
						}
						items = append(items, scoped...)
					case "warning":
						var warning struct {
							Code string `json:"code"`
						}
						if decodeNetworkProviderJSON(content, &warning) != nil || warning.Code != "NO_RESULTS_ON_PAGE" {
							return nil, "", errGoogleWipeInventory
						}
					default:
						return nil, "", errGoogleWipeInventory
					}
				}
			}
		default:
			// A page-level warning means the listing is incomplete.
			return nil, "", errGoogleWipeInventory
		}
	}
	for _, item := range items {
		if !bytes.HasPrefix(bytes.TrimSpace(item), []byte("{")) {
			return nil, "", errGoogleWipeInventory
		}
	}
	return items, next, nil
}

// googleWipeComputeHTTP admits only GETs of one listing, adds the fixed
// projection, bounds the bytes of every page together and keeps the raw
// successful page for the projection-preserving decoder above.
type googleWipeComputeHTTP struct {
	base         http.RoundTripper
	path, fields string
	bytes        int64
	raw          []byte
}

func (t *googleWipeComputeHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	if request == nil || request.URL == nil || request.URL.Scheme != "https" || request.URL.Host != "compute.googleapis.com" || request.URL.User != nil || request.URL.Fragment != "" ||
		request.URL.EscapedPath() != t.path || request.Method != http.MethodGet || (request.Host != "" && request.Host != request.URL.Host) || request.Context().Err() != nil {
		return nil, errGoogleWipeInventory
	}
	query := request.URL.Query()
	for key, values := range query {
		if len(values) != 1 || (key != "maxResults" && key != "pageToken") {
			return nil, errGoogleWipeInventory
		}
	}
	if query.Get("maxResults") != "500" {
		return nil, errGoogleWipeInventory
	}
	projected := request.Clone(request.Context())
	query.Set("fields", t.fields)
	projected.URL.RawQuery = query.Encode()
	response, err := t.base.RoundTrip(projected)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, errGoogleWipeInventory
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, runStdoutLimit-t.bytes+1))
	_ = response.Body.Close()
	t.bytes += int64(len(raw))
	if err != nil || t.bytes > runStdoutLimit || request.Context().Err() != nil {
		return nil, errGoogleWipeInventory
	}
	if response.StatusCode == http.StatusOK {
		t.raw = bytes.Clone(raw)
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
