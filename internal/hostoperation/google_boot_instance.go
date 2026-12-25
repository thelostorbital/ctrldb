// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	compute "cloud.google.com/go/compute/apiv1"
	"cloud.google.com/go/compute/apiv1/computepb"
	"github.com/googleapis/gax-go/v2"
	"github.com/thelostorbital/ctrldb/internal/walltime"
	"google.golang.org/api/option"
)

const bootInstanceKeys = "id name zone status disks boot index interface type mode deviceName source serviceAccounts email scopes"

// Only the transport changes. The caller retains the original incarnation,
// attachment, account, state and two-observation checks on the raw projection.
func googleBootInstance(ctx context.Context, client *http.Client, token escrowToken, expected BootResourceIdentity, target any) error {
	if ctx == nil || ctx.Err() != nil || client == nil || client.Transport == nil || !expected.valid() || token.value == "" || !walltime.Now().Add(30*time.Second).Before(token.expires) {
		return errBootIdentity
	}
	base := *client
	base.Jar = nil
	base.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if base.Timeout <= 0 || base.Timeout > 30*time.Second {
		base.Timeout = 30 * time.Second
	}
	transport := &googleBootInstanceHTTP{client: &base, ctx: ctx, token: token, path: "/compute/v1/" + expected.zonePath() + "/instances/" + expected.InstanceName, fields: bootInstanceFields, keys: bootInstanceKeys, target: target}
	httpClient := &http.Client{Transport: transport, Timeout: base.Timeout, CheckRedirect: base.CheckRedirect}
	reader, err := compute.NewInstancesRESTClient(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))))
	if err != nil {
		return errBootIdentity
	}
	defer func() { _ = reader.Close() }()
	_, err = reader.Get(ctx, &computepb.GetInstanceRequest{Project: expected.Project, Zone: expected.Zone, Instance: expected.InstanceName}, gax.WithRetry(func() gax.Retryer { return nil }))
	if err != nil || !transport.validated || ctx.Err() != nil {
		return errBootIdentity
	}
	return nil
}

const bootDiskKeys = "id name zone status users"

// googleBootDisk reads one attached disk's projection through the official
// Compute client with the same single-request transport as the instance read.
func googleBootDisk(ctx context.Context, client *http.Client, token escrowToken, expected BootResourceIdentity, disk BootDiskIdentity, target any) error {
	if ctx == nil || ctx.Err() != nil || client == nil || client.Transport == nil || !expected.valid() || disk.Name == "" || token.value == "" || !walltime.Now().Add(30*time.Second).Before(token.expires) {
		return errBootIdentity
	}
	if disk != expected.BootDisk && disk != expected.DataDisk {
		return errBootIdentity
	}
	base := *client
	base.Jar = nil
	base.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if base.Timeout <= 0 || base.Timeout > 30*time.Second {
		base.Timeout = 30 * time.Second
	}
	transport := &googleBootInstanceHTTP{client: &base, ctx: ctx, token: token, path: "/compute/v1/" + expected.zonePath() + "/disks/" + disk.Name, fields: bootDiskFields, keys: bootDiskKeys, target: target}
	httpClient := &http.Client{Transport: transport, Timeout: base.Timeout, CheckRedirect: base.CheckRedirect}
	reader, err := compute.NewDisksRESTClient(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))))
	if err != nil {
		return errBootIdentity
	}
	defer func() { _ = reader.Close() }()
	_, err = reader.Get(ctx, &computepb.GetDiskRequest{Project: expected.Project, Zone: expected.Zone, Disk: disk.Name}, gax.WithRetry(func() gax.Retryer { return nil }))
	if err != nil || !transport.validated || ctx.Err() != nil {
		return errBootIdentity
	}
	return nil
}

type googleBootInstanceHTTP struct {
	client    *http.Client
	ctx       context.Context
	token     escrowToken
	path      string
	fields    string
	keys      string
	target    any
	sent      bool
	validated bool
}

func (t *googleBootInstanceHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	if request == nil || request.URL == nil || t.sent || t.ctx.Err() != nil || request.Context().Err() != nil || !walltime.Now().Add(30*time.Second).Before(t.token.expires) ||
		request.Method != http.MethodGet || request.Body != nil || request.URL.Scheme != "https" || request.URL.Host != "compute.googleapis.com" ||
		request.URL.User != nil || request.URL.Fragment != "" || request.URL.RawQuery != "" || request.URL.EscapedPath() != t.path ||
		(request.Host != "" && request.Host != request.URL.Host) || request.Header.Get("Authorization") != "" || request.Header.Get("X-Goog-User-Project") != "" {
		return nil, errBootIdentity
	}
	// GAX can copy lowercase header keys from context metadata. Header.Get
	// alone does not detect those raw map keys before net/http canonicalizes.
	for name := range request.Header {
		if strings.EqualFold(name, "Authorization") || strings.EqualFold(name, "X-Goog-User-Project") {
			return nil, errBootIdentity
		}
	}
	t.sent = true
	projected := request.Clone(request.Context())
	projected.URL.RawQuery = url.Values{"fields": []string{t.fields}}.Encode()
	// Match the former direct reader: only the attached account credential is
	// forwarded. Context metadata cannot add cookies, overrides or credentials.
	projected.Header = http.Header{"Authorization": []string{"Bearer " + t.token.value}}
	response, err := t.client.Do(projected)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, errBootIdentity
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Encoding") != "" {
		return nil, errBootIdentity
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, (32<<10)+1))
	if err != nil || len(raw) > 32<<10 || response.Body.Close() != nil || t.ctx.Err() != nil || !escrowDecode(raw, t.target, t.keys) {
		return nil, errBootIdentity
	}
	t.validated = true
	// Validate before protobuf decoding can discard unknown fields. Domain
	// comparison uses the original JSON, never protobuf default serialization.
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
