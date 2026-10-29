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

type googleZonalOperationKind uint8

const (
	googleZonalDiskInsertion googleZonalOperationKind = iota
	googleZonalDiskSubmission
	googleZonalInstanceSubmission
)

func (k googleZonalOperationKind) fields() string {
	switch k {
	case googleZonalDiskInsertion:
		return diskInsertionProjection
	case googleZonalDiskSubmission:
		return submittedNetworkOperationFields + ",zone"
	case googleZonalInstanceSubmission:
		return instanceOperationProjection
	default:
		return ""
	}
}
func (k googleZonalOperationKind) source() string {
	if k == googleZonalInstanceSubmission {
		return "original VM operation"
	}
	if k == googleZonalDiskSubmission {
		return "original disk operation"
	}
	return "VM original disk operation"
}

var errGoogleZonalOperation = errors.New("google zonal operation read rejected")

type googleZonalOperationTarget struct {
	Identity googleIdentityTarget
	Name     string
	Zone     string
	Kind     googleZonalOperationKind
}

func (t googleZonalOperationTarget) valid() bool {
	return t.Kind.fields() != "" && accountPattern.MatchString(t.Identity.Account) && iamProjectIDPattern.MatchString(t.Identity.Project) && iamUniqueIDPattern.MatchString(t.Identity.ProjectNumber) && networkNamePattern.MatchString(t.Name) && hostDiskZonePattern.MatchString(t.Zone)
}
func (t googleZonalOperationTarget) path() string {
	return "/compute/v1/projects/" + t.Identity.Project + "/zones/" + t.Zone + "/operations/" + t.Name
}

func (c *ReadClient) readZonalDiskOperation(ctx context.Context, common commandContext, name string) ([]byte, error) {
	return c.readZonalOperation(ctx, common, name, googleZonalDiskInsertion)
}
func (c *ReadClient) readSubmittedDiskOperation(ctx context.Context, common commandContext, name string) ([]byte, error) {
	return c.readZonalOperation(ctx, common, name, googleZonalDiskSubmission)
}
func (c *ReadClient) readSubmittedInstanceOperation(ctx context.Context, common commandContext, name string) ([]byte, error) {
	return c.readZonalOperation(ctx, common, name, googleZonalInstanceSubmission)
}
func (c *ReadClient) readZonalOperation(ctx context.Context, common commandContext, name string, kind googleZonalOperationKind) ([]byte, error) {
	failure := &ReadError{kind: ReadFailureProcess, source: kind.source()}
	target := googleZonalOperationTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, name, common.zone, kind}
	if c == nil || ctx == nil || ctx.Err() != nil || !target.valid() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, failure
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
	defer cancel()
	if c.googleIdentity == nil {
		return c.run(bounded, kind.source(), globalArguments(common, "compute", "operations", "describe", name, "--zone="+common.zone, "--format=json("+kind.fields()+")"))
	}
	raw, err := c.googleIdentity.zonalOperation(bounded, target)
	if err != nil {
		return nil, failure
	}
	return raw, nil
}

func (r *googleIdentityReader) zonalOperation(ctx context.Context, target googleZonalOperationTarget) ([]byte, error) {
	if !target.valid() {
		return nil, errGoogleZonalOperation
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
	transport := &googleZonalOperationHTTP{base: r.base, target: target}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{target.Identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, errGoogleZonalOperation
	}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := compute.NewZoneOperationsRESTClient(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, errGoogleZonalOperation
	}
	defer func() { _ = client.Close() }()
	// Polling remains entirely in the domain caller: Get once, no SDK wait,
	// retry, list, or mutation. Retain raw evidence before protobuf normalization.
	_, _ = client.Get(ctx, &computepb.GetZoneOperationRequest{Project: target.Identity.Project, Operation: target.Name, Zone: target.Zone}, gax.WithRetry(func() gax.Retryer { return nil }))
	if ctx.Err() != nil || !transport.success {
		return nil, errGoogleZonalOperation
	}
	// Operations and IAM policies use the same gcloud JSON printer. Reuse its
	// established exact encoder so raw completed-operation evidence preserves
	// sorted keys, whitespace, numeric strings and Unicode behavior.
	encoded, err := legacyProjectPolicyJSON(transport.raw)
	if err != nil || ctx.Err() != nil {
		return nil, errGoogleZonalOperation
	}
	return encoded, nil
}

type googleZonalOperationHTTP struct {
	base    http.RoundTripper
	target  googleZonalOperationTarget
	raw     []byte
	success bool
}

func (t *googleZonalOperationHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google zonal operation transport rejected")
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
