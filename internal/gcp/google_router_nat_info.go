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

func (c *ReadClient) readRouterNATInfo(ctx context.Context, common commandContext, id string) ([]byte, error) {
	target := googleOriginalRouterTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, id, common.region}
	if c == nil || ctx == nil || ctx.Err() != nil || !target.valid() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errRouterInsert
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
	defer cancel()
	if c.googleIdentity == nil {
		return c.run(bounded, "router NAT allocation inventory", globalArguments(common, "compute", "routers", "get-nat-ip-info", id, "--region="+common.region, "--format=json"))
	}
	return c.googleIdentity.routerNATInfo(bounded, target)
}

func (r *googleIdentityReader) routerNATInfo(ctx context.Context, target googleOriginalRouterTarget) ([]byte, error) {
	if !target.valid() {
		return nil, errRouterInsert
	}
	creds, err := r.identityCredentials(ctx, target.Identity)
	if err != nil {
		return nil, err
	}
	defer r.closeIdle()
	if _, err := r.readWithCredentials(ctx, target.Identity, creds); err != nil {
		return nil, err
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleRouterNATInfoHTTP{base: r.base, target: target}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{target.Identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, errRouterInsert
	}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := compute.NewRoutersRESTClient(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, errRouterInsert
	}
	defer func() { _ = client.Close() }()
	// Read every NAT without a natName filter or field projection. Retain the
	// bounded raw response so protobuf decoding cannot hide extra NATs/fields.
	_, _ = client.GetNatIpInfo(ctx, &computepb.GetNatIpInfoRouterRequest{Project: target.Identity.Project, Region: target.Region, Router: target.ID}, gax.WithRetry(func() gax.Retryer { return nil }))
	if ctx.Err() != nil || !transport.success {
		return nil, errRouterInsert
	}
	return googleRouterNATInfoLegacyJSON(transport.raw)
}

type googleRouterNATInfoHTTP struct {
	base    http.RoundTripper
	target  googleOriginalRouterTarget
	raw     []byte
	success bool
}

func (t *googleRouterNATInfoHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google original router transport rejected")
	if req == nil || req.URL == nil || !t.target.valid() || req.URL.Scheme != "https" || req.URL.Host != "compute.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != t.target.path()+"/getNatIpInfo" || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" || req.URL.RawQuery != "" {
		return nil, invalid
	}
	response, err := t.base.RoundTrip(req)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, invalid
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, (128<<10)+1))
	_ = response.Body.Close()
	if err != nil || len(raw) > 128<<10 || req.Context().Err() != nil {
		return nil, invalid
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		t.raw, t.success = raw, true
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}

// The SDK omits empty repeated mapping arrays. Preserve the NAT entry itself
// and all unknown/nonempty fields for the existing domain parser to validate.
func googleRouterNATInfoLegacyJSON(raw []byte) ([]byte, error) {
	var value map[string]any
	if decodeVersionJSON(raw, &value) != nil || value == nil {
		return nil, errRouterInsert
	}
	if result, ok := value["result"].([]any); ok {
		for _, item := range result {
			if row, ok := item.(map[string]any); ok {
				if mappings, ok := row["natIpInfoMappings"].([]any); ok && len(mappings) == 0 {
					delete(row, "natIpInfoMappings")
				}
			}
		}
	}
	return json.Marshal(value)
}
