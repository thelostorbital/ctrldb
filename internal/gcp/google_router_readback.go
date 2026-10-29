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
	"net/url"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	compute "cloud.google.com/go/compute/apiv1"
	"cloud.google.com/go/compute/apiv1/computepb"
	"github.com/googleapis/gax-go/v2"
	"google.golang.org/api/option"
)

const googleOriginalRouterFields = "id,name,selfLink,creationTimestamp,region,network,description,nats,interfaces,bgpPeers,bgp,encryptedInterconnectRouter,nccGateway,md5AuthenticationKeys/name"

type googleOriginalRouterTarget struct {
	Identity googleIdentityTarget
	ID       string
	Region   string
}

func (t googleOriginalRouterTarget) valid() bool {
	return accountPattern.MatchString(t.Identity.Account) && iamProjectIDPattern.MatchString(t.Identity.Project) && iamUniqueIDPattern.MatchString(t.Identity.ProjectNumber) && validNetworkID(t.ID) && networkRegionPattern.MatchString(t.Region)
}

func (t googleOriginalRouterTarget) path() string {
	return "/compute/v1/projects/" + t.Identity.Project + "/regions/" + t.Region + "/routers/" + t.ID
}

func (c *ReadClient) readOriginalRouter(ctx context.Context, common commandContext, id string) ([]byte, error) {
	target := googleOriginalRouterTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, id, common.region}
	if c == nil || ctx == nil || ctx.Err() != nil || !target.valid() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errRouterInsert
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
	defer cancel()
	if c.googleIdentity == nil {
		return c.run(bounded, "submitted router identity", globalArguments(common, "compute", "routers", "describe", id, "--region="+common.region, "--format=json("+provisionedRouterFields+")"))
	}
	return c.googleIdentity.originalRouter(bounded, target)
}

func (r *googleIdentityReader) originalRouter(ctx context.Context, target googleOriginalRouterTarget) ([]byte, error) {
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
	transport := &googleOriginalRouterHTTP{base: r.base, target: target}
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
	// Match the SDK's numeric Get selector. Keep the raw projection so protobuf
	// decoding cannot discard unknown fields or normalize ambiguous evidence.
	// The unchanged domain parser validates it before any proof can be returned.
	_, _ = client.Get(ctx, &computepb.GetRouterRequest{Project: target.Identity.Project, Region: target.Region, Router: target.ID}, gax.WithRetry(func() gax.Retryer { return nil }))
	if ctx.Err() != nil || !transport.success {
		return nil, errRouterInsert
	}
	return googleRouterLegacyJSON(transport.raw)
}

type googleOriginalRouterHTTP struct {
	base    http.RoundTripper
	target  googleOriginalRouterTarget
	raw     []byte
	success bool
}

func (t *googleOriginalRouterHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google original router transport rejected")
	if req == nil || req.URL == nil || !t.target.valid() || req.URL.Scheme != "https" || req.URL.Host != "compute.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != t.target.path() || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" || req.URL.RawQuery != "" {
		return nil, invalid
	}
	projected := req.Clone(req.Context())
	projected.URL.RawQuery = url.Values{"fields": []string{googleOriginalRouterFields}}.Encode()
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

// The SDK printer omits empty repeated fields and sorts nested object keys.
// NATs are retained as RawMessage in canonical receipts, so reproduce only these
// documented repeated-field omissions. Unknown, null, and nonempty fields stay
// visible to the unchanged domain matcher.
func googleRouterLegacyJSON(raw []byte) ([]byte, error) {
	var value map[string]any
	if decodeVersionJSON(raw, &value) != nil || value == nil {
		return nil, errRouterInsert
	}
	omitEmpty := func(v map[string]any, fields ...string) {
		for _, name := range fields {
			if a, ok := v[name].([]any); ok && len(a) == 0 {
				delete(v, name)
			}
		}
	}
	omitEmpty(value, "interfaces", "bgpPeers", "md5AuthenticationKeys")
	if nats, ok := value["nats"].([]any); ok {
		for _, item := range nats {
			nat, ok := item.(map[string]any)
			if !ok {
				continue
			}
			omitEmpty(nat, "drainNatIps", "endpointTypes", "nat64Subnetworks", "natIps", "rules", "subnetworks")
			if subnets, ok := nat["subnetworks"].([]any); ok {
				for _, item := range subnets {
					if subnet, ok := item.(map[string]any); ok {
						omitEmpty(subnet, "secondaryIpRangeNames", "sourceIpRangesToNat")
					}
				}
			}
		}
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, errRouterInsert
	}
	return legacyProjectPolicyJSON(encoded)
}
