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

const googleOriginalSubnetFields = "id,name,selfLink,region,network,creationTimestamp,description,ipCidrRange,privateIpGoogleAccess,purpose,stackType,enableFlowLogs,logConfig/enable,secondaryIpRanges,privateIpv6GoogleAccess,ipv6CidrRange,internalIpv6Prefix,externalIpv6Prefix,ipv6AccessType,reservedInternalRange,allowSubnetCidrRoutesOverlap"

type googleOriginalSubnetTarget struct {
	Identity googleIdentityTarget
	ID       string
	Region   string
}

func (t googleOriginalSubnetTarget) valid() bool {
	return accountPattern.MatchString(t.Identity.Account) && iamProjectIDPattern.MatchString(t.Identity.Project) && iamUniqueIDPattern.MatchString(t.Identity.ProjectNumber) && validNetworkID(t.ID) && networkRegionPattern.MatchString(t.Region)
}

func (t googleOriginalSubnetTarget) path() string {
	return "/compute/v1/projects/" + t.Identity.Project + "/regions/" + t.Region + "/subnetworks/" + t.ID
}

func (c *ReadClient) readOriginalSubnet(ctx context.Context, common commandContext, id string) ([]byte, error) {
	target := googleOriginalSubnetTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, id, common.region}
	if c == nil || ctx == nil || ctx.Err() != nil || !target.valid() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errSubnetInsert
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
	defer cancel()
	if c.googleIdentity == nil {
		return c.run(bounded, "submitted subnet identity", globalArguments(common, "compute", "networks", "subnets", "describe", id, "--region="+common.region, "--format=json("+submittedSubnetFields+")"))
	}
	return c.googleIdentity.originalSubnet(bounded, target)
}

func (r *googleIdentityReader) originalSubnet(ctx context.Context, target googleOriginalSubnetTarget) ([]byte, error) {
	if !target.valid() {
		return nil, errSubnetInsert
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
	transport := &googleOriginalSubnetHTTP{base: r.base, target: target}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{target.Identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, errSubnetInsert
	}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := compute.NewSubnetworksRESTClient(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, errSubnetInsert
	}
	defer func() { _ = client.Close() }()
	// Match the SDK's numeric Get selector. Keep the raw projection so protobuf
	// decoding cannot discard unknown fields or normalize ambiguous evidence.
	// The unchanged domain parser validates it before any proof can be returned.
	_, _ = client.Get(ctx, &computepb.GetSubnetworkRequest{Project: target.Identity.Project, Region: target.Region, Subnetwork: target.ID}, gax.WithRetry(func() gax.Retryer { return nil }))
	if ctx.Err() != nil || !transport.success {
		return nil, errSubnetInsert
	}
	return transport.raw, nil
}

type googleOriginalSubnetHTTP struct {
	base    http.RoundTripper
	target  googleOriginalSubnetTarget
	raw     []byte
	success bool
}

func (t *googleOriginalSubnetHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google original subnet transport rejected")
	if req == nil || req.URL == nil || !t.target.valid() || req.URL.Scheme != "https" || req.URL.Host != "compute.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != t.target.path() || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" || req.URL.RawQuery != "" {
		return nil, invalid
	}
	projected := req.Clone(req.Context())
	projected.URL.RawQuery = url.Values{"fields": []string{googleOriginalSubnetFields}}.Encode()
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
