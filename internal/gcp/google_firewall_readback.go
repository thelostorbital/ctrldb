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

const applicationFirewallReadbackFields = "id,name,network,direction,priority,disabled,sourceServiceAccounts,targetServiceAccounts,allowed,logConfig,sourceRanges,sourceTags,targetTags,denied"

type googleFirewallReadbackKind uint8

const (
	googleFirewallAdministrativeReadback googleFirewallReadbackKind = iota
	googleFirewallApplicationReadback
)

func (k googleFirewallReadbackKind) fields() string {
	switch k {
	case googleFirewallAdministrativeReadback:
		return provisionedFirewallFields
	case googleFirewallApplicationReadback:
		return applicationFirewallReadbackFields
	default:
		return ""
	}
}

type googleOriginalFirewallTarget struct {
	Identity googleIdentityTarget
	ID       string
	Name     string
	Kind     googleFirewallReadbackKind
}

func (t googleOriginalFirewallTarget) valid() bool {
	return accountPattern.MatchString(t.Identity.Account) && iamProjectIDPattern.MatchString(t.Identity.Project) && iamUniqueIDPattern.MatchString(t.Identity.ProjectNumber) && t.selector() != ""
}

func (t googleOriginalFirewallTarget) selector() string {
	switch t.Kind {
	case googleFirewallAdministrativeReadback:
		if t.Name == "" && validNetworkID(t.ID) {
			return t.ID
		}
	case googleFirewallApplicationReadback:
		if t.ID == "" && networkNamePattern.MatchString(t.Name) {
			return t.Name
		}
	}
	return ""
}

func (t googleOriginalFirewallTarget) path() string {
	return "/compute/v1/projects/" + t.Identity.Project + "/global/firewalls/" + t.selector()
}

func (c *ReadClient) readOriginalFirewall(ctx context.Context, common commandContext, id string) ([]byte, error) {
	target := googleOriginalFirewallTarget{Identity: googleIdentityTarget{common.account, common.project, common.projectNumber}, ID: id}
	if ctx == nil || ctx.Err() != nil || !target.valid() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errFirewallInsert
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
	defer cancel()
	if c.googleIdentity == nil {
		return c.run(bounded, "original administrative firewall", globalArguments(common, "compute", "firewall-rules", "describe", id, "--format=json("+provisionedFirewallFields+")"))
	}
	return c.googleIdentity.originalFirewall(bounded, target)
}

func (c *ReadClient) readApplicationFirewall(ctx context.Context, common commandContext, name string) ([]byte, error) {
	target := googleOriginalFirewallTarget{Identity: googleIdentityTarget{common.account, common.project, common.projectNumber}, Name: name, Kind: googleFirewallApplicationReadback}
	if c == nil || ctx == nil || ctx.Err() != nil || !target.valid() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errApplicationFirewall
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
	defer cancel()
	if c.googleIdentity == nil {
		return c.run(bounded, "original application firewall", globalArguments(common, "compute", "firewall-rules", "describe", name, "--format=json("+applicationFirewallReadbackFields+")"))
	}
	return c.googleIdentity.originalFirewall(bounded, target)
}

func (r *googleIdentityReader) originalFirewall(ctx context.Context, target googleOriginalFirewallTarget) ([]byte, error) {
	if !target.valid() {
		return nil, errFirewallInsert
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
	transport := &googleOriginalFirewallHTTP{base: r.base, target: target}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{target.Identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, errFirewallInsert
	}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := compute.NewFirewallsRESTClient(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, errFirewallInsert
	}
	defer func() { _ = client.Close() }()
	// Preserve the caller's numeric or name Get selector. Keep the raw projection so protobuf
	// decoding cannot discard unknown fields or normalize ambiguous evidence.
	// The unchanged domain parser validates it before any proof can be returned.
	_, _ = client.Get(ctx, &computepb.GetFirewallRequest{Project: target.Identity.Project, Firewall: target.selector()}, gax.WithRetry(func() gax.Retryer { return nil }))
	if ctx.Err() != nil || !transport.success {
		return nil, errFirewallInsert
	}
	return transport.raw, nil
}

type googleOriginalFirewallHTTP struct {
	base    http.RoundTripper
	target  googleOriginalFirewallTarget
	raw     []byte
	success bool
}

func (t *googleOriginalFirewallHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google original firewall transport rejected")
	if req == nil || req.URL == nil || !t.target.valid() || req.URL.Scheme != "https" || req.URL.Host != "compute.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != t.target.path() || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" || req.URL.RawQuery != "" {
		return nil, invalid
	}
	projected := req.Clone(req.Context())
	projected.URL.RawQuery = url.Values{"fields": []string{t.target.Kind.fields()}}.Encode()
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
