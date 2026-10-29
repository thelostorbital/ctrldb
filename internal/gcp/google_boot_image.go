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

const googleBootImageFields = "id,name,selfLink,family,creationTimestamp,status,architecture,diskSizeGb,deprecated,guestOsFeatures"

var errGoogleBootImage = errors.New("google boot image read rejected")

type googleBootImageKind uint8

const (
	googleBootImageFamily googleBootImageKind = iota
	googleBootImageNumeric
)

type googleBootImageTarget struct {
	Identity     googleIdentityTarget
	ImageProject string
	Selector     string
	Kind         googleBootImageKind
}

func (t googleBootImageTarget) valid() bool {
	return accountPattern.MatchString(t.Identity.Account) && iamProjectIDPattern.MatchString(t.Identity.Project) && iamUniqueIDPattern.MatchString(t.Identity.ProjectNumber) && iamProjectIDPattern.MatchString(t.ImageProject) && ((t.Kind == googleBootImageFamily && networkNamePattern.MatchString(t.Selector)) || (t.Kind == googleBootImageNumeric && validNetworkID(t.Selector)))
}
func (t googleBootImageTarget) path() string {
	prefix := "/compute/v1/projects/" + t.ImageProject + "/global/images/"
	if t.Kind == googleBootImageFamily {
		return prefix + "family/" + t.Selector
	}
	return prefix + t.Selector
}

// The publisher project is distinct from the verified deployment/quota project.
// Do not substitute publisher identity into credential selection or require
// Resource Manager visibility on a public image publisher.
func (c *ReadClient) readBootImage(ctx context.Context, common commandContext, publisher, selector string, kind googleBootImageKind) ([]byte, error) {
	failure := &ReadError{kind: ReadFailureProcess, source: "boot image incarnation"}
	target := googleBootImageTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, publisher, selector, kind}
	if c == nil || ctx == nil || ctx.Err() != nil || !target.valid() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, failure
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
	defer cancel()
	if c.googleIdentity == nil {
		verb := "describe-from-family"
		if kind == googleBootImageNumeric {
			verb = "describe"
		}
		common.project = publisher
		return c.run(bounded, "boot image incarnation", append(globalArguments(common, "compute", "images", verb, selector), bootImageProjection))
	}
	raw, err := c.googleIdentity.bootImageRead(bounded, target)
	if err != nil {
		return nil, failure
	}
	return raw, nil
}

func (r *googleIdentityReader) bootImageRead(ctx context.Context, target googleBootImageTarget) ([]byte, error) {
	if !target.valid() {
		return nil, errGoogleBootImage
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
	transport := &googleBootImageHTTP{base: r.base, target: target}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{target.Identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, errGoogleBootImage
	}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := compute.NewImagesRESTClient(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, errGoogleBootImage
	}
	defer func() { _ = client.Close() }()
	// Keep raw projected JSON for the existing strict domain parser and canonical
	// pin; protobuf normalization must not erase malformed or unknown evidence.
	if target.Kind == googleBootImageFamily {
		_, _ = client.GetFromFamily(ctx, &computepb.GetFromFamilyImageRequest{Project: target.ImageProject, Family: target.Selector}, gax.WithRetry(func() gax.Retryer { return nil }))
	} else {
		_, _ = client.Get(ctx, &computepb.GetImageRequest{Project: target.ImageProject, Image: target.Selector}, gax.WithRetry(func() gax.Retryer { return nil }))
	}
	if ctx.Err() != nil || !transport.success {
		return nil, errGoogleBootImage
	}
	return transport.raw, nil
}

type googleBootImageHTTP struct {
	base    http.RoundTripper
	target  googleBootImageTarget
	raw     []byte
	success bool
}

func (t *googleBootImageHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google boot image transport rejected")
	if req == nil || req.URL == nil || !t.target.valid() || req.URL.Scheme != "https" || req.URL.Host != "compute.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != t.target.path() || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" || req.URL.RawQuery != "" {
		return nil, invalid
	}
	projected := req.Clone(req.Context())
	projected.URL.RawQuery = url.Values{"fields": []string{googleBootImageFields}}.Encode()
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
