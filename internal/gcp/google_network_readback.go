// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	compute "cloud.google.com/go/compute/apiv1"
	"cloud.google.com/go/compute/apiv1/computepb"
	"github.com/googleapis/gax-go/v2"
	"google.golang.org/api/option"
)

const googleOriginalNetworkFields = "id,name,selfLink,description,creationTimestamp,autoCreateSubnetworks,routingConfig/routingMode,mtu,subnetworks,peerings,IPv4Range,firewallPolicy"

// Closed projections preserve each existing domain parser's exact contract.
type googleNetworkReadProjection uint8

const (
	googleNetworkFullProjection googleNetworkReadProjection = iota
	googleSubnetParentProjection
)

func (p googleNetworkReadProjection) fields() (string, bool) {
	switch p {
	case googleNetworkFullProjection:
		return googleOriginalNetworkFields, true
	case googleSubnetParentProjection:
		return submittedSubnetParentFields, true
	default:
		return "", false
	}
}

type googleOriginalNetworkTarget struct {
	Identity googleIdentityTarget
	ID       string
}

func (t googleOriginalNetworkTarget) valid() bool {
	return accountPattern.MatchString(t.Identity.Account) && iamProjectIDPattern.MatchString(t.Identity.Project) && iamUniqueIDPattern.MatchString(t.Identity.ProjectNumber) && validNetworkID(t.ID)
}

func (t googleOriginalNetworkTarget) path() string {
	return "/compute/v1/projects/" + t.Identity.Project + "/global/networks/" + t.ID
}

func (c *ReadClient) readOriginalNetwork(ctx context.Context, common commandContext, id string) ([]byte, error) {
	target := googleOriginalNetworkTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, id}
	if c == nil || ctx == nil || ctx.Err() != nil || !target.valid() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errNetworkInsert
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
	defer cancel()
	if c.googleIdentity == nil {
		return c.run(bounded, "submitted network identity", globalArguments(common, "compute", "networks", "describe", id, "--format=json("+submittedNetworkFields+")"))
	}
	return c.googleIdentity.originalNetwork(bounded, target)
}

func (r *googleIdentityReader) originalNetwork(ctx context.Context, target googleOriginalNetworkTarget) ([]byte, error) {
	return r.originalNetworkWithProjection(ctx, target, googleNetworkFullProjection)
}

func (r *googleIdentityReader) originalNetworkWithProjection(ctx context.Context, target googleOriginalNetworkTarget, projection googleNetworkReadProjection) ([]byte, error) {
	_, valid := projection.fields()
	if !target.valid() || !valid {
		return nil, errNetworkInsert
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
	transport := &googleOriginalNetworkHTTP{base: r.base, target: target, projection: projection}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{target.Identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, errNetworkInsert
	}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := compute.NewNetworksRESTClient(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, errNetworkInsert
	}
	defer func() { _ = client.Close() }()
	// Match the SDK's numeric Get selector. Keep the raw projection so protobuf
	// decoding cannot discard unknown fields or normalize ambiguous evidence.
	// The unchanged domain parser validates it before any proof can be returned.
	_, _ = client.Get(ctx, &computepb.GetNetworkRequest{Project: target.Identity.Project, Network: target.ID}, gax.WithRetry(func() gax.Retryer { return nil }))
	if ctx.Err() != nil || !transport.success {
		return nil, errNetworkInsert
	}
	return transport.raw, nil
}

type googleOriginalNetworkHTTP struct {
	projection googleNetworkReadProjection
	base       http.RoundTripper
	target     googleOriginalNetworkTarget
	raw        []byte
	success    bool
}

func (t *googleOriginalNetworkHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google original network transport rejected")
	fields, valid := t.projection.fields()
	if !valid || req == nil || req.URL == nil || !t.target.valid() || req.URL.Scheme != "https" || req.URL.Host != "compute.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != t.target.path() || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" || req.URL.RawQuery != "" {
		return nil, invalid
	}
	projected := req.Clone(req.Context())
	projected.URL.RawQuery = url.Values{"fields": []string{fields}}.Encode()
	response, err := t.base.RoundTrip(projected)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, invalid
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, readStdoutLimit+1))
	_ = response.Body.Close()
	if err != nil || int64(len(raw)) > readStdoutLimit || req.Context().Err() != nil {
		return nil, invalid
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		t.raw, t.success = raw, true
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
