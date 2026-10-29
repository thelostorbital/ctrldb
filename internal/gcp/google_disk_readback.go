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

type googleOriginalDiskTarget struct {
	Identity googleIdentityTarget
	Zone     string
	ID       string
}

type googleDiskReadKind uint8

const (
	googleDiskProvisioned googleDiskReadKind = iota
	googleDiskHost
	googleDiskHostCapacity
)

func (k googleDiskReadKind) fields() string {
	switch k {
	case googleDiskProvisioned:
		return provisionedDiskProjection
	case googleDiskHost:
		return hostDiskProjection
	case googleDiskHostCapacity:
		return hostDiskProjection + ",sizeGb,type"
	default:
		return ""
	}
}

func (t googleOriginalDiskTarget) valid() bool {
	return accountPattern.MatchString(t.Identity.Account) && iamProjectIDPattern.MatchString(t.Identity.Project) && iamUniqueIDPattern.MatchString(t.Identity.ProjectNumber) && hostDiskZonePattern.MatchString(t.Zone) && validNetworkID(t.ID)
}

func (t googleOriginalDiskTarget) path() string {
	return "/compute/v1/projects/" + t.Identity.Project + "/zones/" + t.Zone + "/disks/" + t.ID
}

func (c *ReadClient) readOriginalDisk(ctx context.Context, common commandContext, zone, id string) ([]byte, error) {
	target := googleOriginalDiskTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, zone, id}
	if ctx == nil || ctx.Err() != nil || !target.valid() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errDiskInsert
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
	defer cancel()
	if c.googleIdentity == nil {
		return c.run(bounded, "original provisioned disk", globalArguments(common, "compute", "disks", "describe", id, "--zone="+zone, "--format=json("+provisionedDiskProjection+")"))
	}
	return c.googleIdentity.originalDisk(bounded, target)
}

func (r *googleIdentityReader) originalDisk(ctx context.Context, target googleOriginalDiskTarget) ([]byte, error) {
	return r.diskReadback(ctx, target, googleDiskProvisioned)
}

func (c *ReadClient) readHostDiskMetadata(ctx context.Context, common commandContext, id string, capacity bool) ([]byte, error) {
	failure := &ReadError{kind: ReadFailureProcess, source: "host disk incarnation"}
	target := googleOriginalDiskTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, common.zone, id}
	if ctx == nil || ctx.Err() != nil || !target.valid() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, failure
	}
	kind := googleDiskHost
	if capacity {
		kind = googleDiskHostCapacity
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
	defer cancel()
	if c.googleIdentity == nil {
		return c.run(bounded, "host disk incarnation", hostDiskArguments(common, "disks", id, kind.fields()))
	}
	raw, err := c.googleIdentity.diskReadback(bounded, target, kind)
	if err != nil {
		return nil, failure
	}
	return raw, nil
}

func (r *googleIdentityReader) diskReadback(ctx context.Context, target googleOriginalDiskTarget, kind googleDiskReadKind) ([]byte, error) {
	if !target.valid() || kind.fields() == "" {
		return nil, errDiskInsert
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
	transport := &googleOriginalDiskHTTP{base: r.base, target: target, kind: kind}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{target.Identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, errDiskInsert
	}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := compute.NewDisksRESTClient(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, errDiskInsert
	}
	defer func() { _ = client.Close() }()
	// Match the SDK's numeric Get selector. Keep the raw projection so protobuf
	// decoding cannot discard unknown fields or normalize ambiguous evidence.
	// The unchanged domain parser validates it before any proof can be returned.
	_, _ = client.Get(ctx, &computepb.GetDiskRequest{Project: target.Identity.Project, Zone: target.Zone, Disk: target.ID}, gax.WithRetry(func() gax.Retryer { return nil }))
	if ctx.Err() != nil || !transport.success {
		return nil, errDiskInsert
	}
	return transport.raw, nil
}

type googleOriginalDiskHTTP struct {
	base    http.RoundTripper
	target  googleOriginalDiskTarget
	kind    googleDiskReadKind
	raw     []byte
	success bool
}

func (t *googleOriginalDiskHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google original disk transport rejected")
	if req == nil || req.URL == nil || !t.target.valid() || t.kind.fields() == "" || req.URL.Scheme != "https" || req.URL.Host != "compute.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != t.target.path() || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" || req.URL.RawQuery != "" {
		return nil, invalid
	}
	projected := req.Clone(req.Context())
	projected.URL.RawQuery = url.Values{"fields": []string{t.kind.fields()}}.Encode()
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
