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
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	compute "cloud.google.com/go/compute/apiv1"
	"cloud.google.com/go/compute/apiv1/computepb"
	"github.com/googleapis/gax-go/v2"
	"google.golang.org/api/option"
)

const googleIAMSubnetPolicyProjection = "bindings,etag,version"

type googleIAMSubnetTarget struct {
	Identity       googleIdentityTarget
	Subnet, Region string
}

func (t googleIAMSubnetTarget) valid() bool {
	return accountPattern.MatchString(t.Identity.Account) && runProjectPattern.MatchString(t.Identity.Project) && networkNamePattern.MatchString(t.Subnet) && networkRegionPattern.MatchString(t.Region)
}
func (t googleIAMSubnetTarget) path() string {
	return "/compute/v1/projects/" + t.Identity.Project + "/regions/" + t.Region + "/subnetworks/" + t.Subnet + "/getIamPolicy"
}

var errGoogleIAMSubnetPolicy = errors.New("google IAM subnet policy unavailable")

func (client *IAMClient) subnetPolicyReader(common commandContext, subnet, region string) iamPolicyRead {
	return func(ctx context.Context) (iamPolicy, error) {
		return client.readSubnetPolicy(ctx, common, subnet, region)
	}
}

func (client *IAMClient) readSubnetPolicy(ctx context.Context, common commandContext, subnet, region string) (iamPolicy, error) {
	if client.googleIdentity == nil {
		return client.readPolicy(ctx, iamSubnetworkPolicyGetArguments(common, subnet, region))
	}
	target := googleIAMSubnetTarget{Identity: googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}, Subnet: subnet, Region: region}
	if ctx == nil || ctx.Err() != nil || !target.valid() || client.commandTimeout <= 0 || client.commandTimeout > iamMaxCommandTimeout {
		return iamPolicy{}, iamError(IAMFailureInvalid, iamSchemaSubnetworkPolicyGet)
	}
	bounded, cancel := context.WithTimeout(ctx, client.commandTimeout)
	defer cancel()
	raw, err := client.googleIdentity.iamSubnetPolicyDocument(bounded, target)
	if err != nil || bounded.Err() != nil {
		return iamPolicy{}, iamError(IAMFailureProcess, iamSchemaSubnetworkPolicyGet)
	}
	policy, err := iamParseProviderPolicy(raw)
	if err != nil {
		return iamPolicy{}, iamError(IAMFailureSchema, iamSchemaSubnetworkPolicyGet)
	}
	return policy, nil
}

func (r *googleIdentityReader) iamSubnetPolicyDocument(ctx context.Context, target googleIAMSubnetTarget) ([]byte, error) {
	if !target.valid() {
		return nil, errGoogleIAMSubnetPolicy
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
	transport := &googleIAMSubnetPolicyHTTP{base: r.base, target: target}
	client, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{target.Identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, errGoogleIAMSubnetPolicy
	}
	client.Timeout = 30 * time.Second
	client.CheckRedirect = noGoogleIdentityRedirect
	client.Transport = googleReadContextHTTP{ctx: ctx, base: client.Transport}
	api, err := compute.NewSubnetworksRESTClient(ctx, option.WithHTTPClient(client), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, errGoogleIAMSubnetPolicy
	}
	defer func() { _ = api.Close() }()
	// Match the installed GA command: requested-policy-version is omitted.
	// Preserve the raw projection for the existing parser and canonical records.
	policy, err := api.GetIamPolicy(ctx, &computepb.GetIamPolicySubnetworkRequest{Project: target.Identity.Project, Region: target.Region, Resource: target.Subnet}, gax.WithRetry(func() gax.Retryer { return nil }))
	if err != nil || policy == nil || ctx.Err() != nil || len(transport.raw) == 0 {
		return nil, errGoogleIAMSubnetPolicy
	}
	return transport.raw, nil
}

type googleIAMSubnetPolicyHTTP struct {
	base   http.RoundTripper
	target googleIAMSubnetTarget
	raw    []byte
}

func (t *googleIAMSubnetPolicyHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google IAM subnet policy transport rejected")
	if req == nil || req.URL == nil || !t.target.valid() || req.URL.Scheme != "https" || req.URL.Host != "compute.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != t.target.path() || req.Method != http.MethodGet || (req.Body != nil && req.Body != http.NoBody) || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || req.Header.Get("If-None-Match") != "" {
		return nil, invalid
	}
	if req.URL.RawQuery != "" {
		return nil, invalid
	}
	projected := req.Clone(req.Context())
	q := projected.URL.Query()
	q.Set("fields", googleIAMSubnetPolicyProjection)
	projected.URL.RawQuery = q.Encode()
	response, err := t.base.RoundTrip(projected)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, invalid
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, iamStdoutLimit+1))
	_ = response.Body.Close()
	if err != nil || len(raw) > iamStdoutLimit || req.Context().Err() != nil {
		return nil, invalid
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		t.raw = raw
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
