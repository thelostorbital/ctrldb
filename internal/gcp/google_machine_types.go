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

const googleMachineTypesProjection = "items(name,zone,guestCpus,memoryMb,isSharedCpu,deprecated(state),selfLink),nextPageToken,warning(code)"

func googleMachineTypesFailure() error {
	return &ReadError{kind: ReadFailureSchema, source: schemaMachineTypes}
}

func (c *ReadClient) googleMachineTypes(ctx context.Context, common commandContext) ([]byte, error) {
	if c.googleIdentity == nil {
		return c.run(ctx, schemaMachineTypes, globalArguments(common, "compute", "machine-types", "list", "--zones="+common.zone, "--format=json(name,zone,guestCpus,memoryMb,isSharedCpu,deprecated.state,selfLink)"))
	}
	if ctx == nil || c.commandTimeout <= 0 || c.commandTimeout > readTimeout || !runZonePattern.MatchString(common.zone) {
		return nil, googleMachineTypesFailure()
	}
	target := googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}
	result, err := c.reusedReadFor(ctx, "google-machine-types", struct {
		Identity googleIdentityTarget
		Zone     string
	}{target, common.zone}, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		tracing, started := providerTraceEnabled(), time.Now()
		raw, err := c.googleIdentity.machineTypes(bounded, target, common.zone)
		if tracing {
			// Keep the existing logical command identity in forensic records only.
			// The supported client above dispatches typed API requests, never argv.
			result, traceErr := runner.Result{Stdout: raw}, err
			if err != nil {
				result.ExitCode = 1
				if bounded.Err() != nil {
					traceErr = bounded.Err()
				}
			}
			traceProvider(globalArguments(common, "compute", "machine-types", "list", "--zones="+common.zone, "--format=json(name,zone,guestCpus,memoryMb,isSharedCpu,deprecated.state,selfLink)"), "", "google-client", started, result, traceErr)
		}
		return runner.Result{Stdout: raw}, err
	})
	return result.Stdout, err
}

func (r *googleIdentityReader) machineTypes(ctx context.Context, target googleIdentityTarget, zone string) ([]byte, error) {
	if !runZonePattern.MatchString(zone) {
		return nil, googleMachineTypesFailure()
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
	transport := &googleMachineTypesHTTP{base: r.base, project: identity.Project, zone: zone}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, googleMachineTypesFailure()
	}
	httpClient.Transport = googleReadContextHTTP{ctx: ctx, base: httpClient.Transport}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := compute.NewMachineTypesRESTClient(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, googleMachineTypesFailure()
	}
	defer func() { _ = client.Close() }()
	// No filter, partial-success opt-in, default retry, or new timeout. Every
	// page belongs to the same verified project and caller-bounded operation.
	pages := client.List(ctx, &computepb.ListMachineTypesRequest{Project: identity.Project, Zone: zone}, gax.WithRetry(func() gax.Retryer { return nil }))
	seenTokens := map[string]bool{"": true}
	seenMachines := map[string]bool{}
	values := make([]machineWire, 0)
	token := ""
	for {
		items, next, err := pages.InternalFetch(500, token)
		if err != nil || ctx.Err() != nil {
			return nil, googleMachineTypesFailure()
		}
		for _, item := range items {
			if item == nil || seenMachines[item.GetName()] {
				return nil, googleMachineTypesFailure()
			}
			value := machineWire{Name: item.GetName(), Zone: item.GetZone(), GuestCPUs: int64(item.GetGuestCpus()), MemoryMB: int64(item.GetMemoryMb()), IsSharedCPU: item.GetIsSharedCpu(), SelfLink: item.GetSelfLink()}
			if item.Deprecated != nil {
				value.Deprecated = &deprecatedWire{State: item.Deprecated.GetState()}
			}
			if !validGoogleMachineType(value, identity.Project, zone) {
				return nil, googleMachineTypesFailure()
			}
			seenMachines[value.Name] = true
			values = append(values, value)
		}
		if next == "" {
			break
		}
		if seenTokens[next] {
			return nil, googleMachineTypesFailure()
		}
		seenTokens[next] = true
		token = next
	}
	raw, err := json.Marshal(values)
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, googleMachineTypesFailure()
	}
	return raw, nil
}

func validGoogleMachineType(value machineWire, project, zone string) bool {
	_, ok := deprecatedValue(value.Deprecated)
	location, locationOK := normalizeComputeLocation(value.Zone, project, "zones")
	if value.Zone == zone {
		location, locationOK = zone, true
	}
	return ok && locationOK && location == zone && networkNamePattern.MatchString(value.Name) &&
		value.GuestCPUs > 0 && value.MemoryMB > 0 &&
		computeSelfLinkMatches(value.SelfLink, "projects/"+project+"/zones/"+zone+"/machineTypes/"+value.Name)
}

// Buffer and validate the exact projection before the generated protobuf
// decoder can discard unknown fields or normalize missing/ambiguous data.
// The byte allowance is shared across every page of one observation.
type googleMachineTypesHTTP struct {
	base    http.RoundTripper
	project string
	zone    string
	bytes   int64
}

func (t *googleMachineTypesHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	invalid := errors.New("Google machine types transport rejected")
	if request == nil || request.URL == nil || request.URL.Scheme != "https" || request.URL.Host != "compute.googleapis.com" || request.URL.User != nil || request.URL.Fragment != "" ||
		request.URL.EscapedPath() != "/compute/v1/projects/"+t.project+"/zones/"+t.zone+"/machineTypes" || request.Method != http.MethodGet || (request.Host != "" && request.Host != request.URL.Host) || request.Context().Err() != nil {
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
	query.Set("fields", googleMachineTypesProjection)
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
			Items         []*machineWire `json:"items"`
			NextPageToken string         `json:"nextPageToken"`
			Warning       *struct {
				Code string `json:"code"`
			} `json:"warning"`
		}
		if decodeVersionJSON(raw, &page) != nil {
			return nil, invalid
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil || fields == nil {
			return nil, invalid
		}
		for _, v := range fields {
			if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
				return nil, invalid
			}
		}
		if !googleTopologyExactKeys(fields) {
			return nil, invalid
		}
		if page.Warning != nil && (page.Warning.Code != "NO_RESULTS_ON_PAGE" || len(page.Items) != 0) {
			return nil, invalid
		}
		for _, item := range page.Items {
			if item == nil || !validGoogleMachineType(*item, t.project, t.zone) {
				return nil, invalid
			}
		}
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
