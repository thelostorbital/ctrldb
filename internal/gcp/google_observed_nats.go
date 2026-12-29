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

const googleObservedNATFields = "nats(name,natIpAllocateOption,sourceSubnetworkIpRangesToNat,natIps,type)"

func googleObservedNATFailure() error {
	return &ReadError{kind: ReadFailureSchema, source: "NAT observation"}
}

type googleObservedNATProcessError struct{ error }

func (e *googleObservedNATProcessError) Unwrap() error { return e.error }

type googleObservedNATTarget struct {
	Identity googleIdentityTarget
	Name     string
	Region   string
}

func (t googleObservedNATTarget) valid() bool {
	return accountPattern.MatchString(t.Identity.Account) && iamProjectIDPattern.MatchString(t.Identity.Project) && iamUniqueIDPattern.MatchString(t.Identity.ProjectNumber) && (networkNamePattern.MatchString(t.Name) || validNetworkID(t.Name)) && networkRegionPattern.MatchString(t.Region)
}

func (t googleObservedNATTarget) path() string {
	return "/compute/v1/projects/" + t.Identity.Project + "/regions/" + t.Region + "/routers/" + t.Name
}

func (r *googleIdentityReader) observedNATs(ctx context.Context, target googleObservedNATTarget) ([]byte, error) {
	if !target.valid() {
		return nil, googleObservedNATFailure()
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
	transport := &googleObservedNATHTTP{base: r.base, target: target}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{target.Identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, googleObservedNATFailure()
	}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := compute.NewRoutersRESTClient(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, googleObservedNATFailure()
	}
	defer func() { _ = client.Close() }()
	// The SDK NAT list command performs a named router Get and returns its NATs.
	// Preserve the raw projection for the unchanged domain parser.
	_, _ = client.Get(ctx, &computepb.GetRouterRequest{Project: target.Identity.Project, Region: target.Region, Router: target.Name}, gax.WithRetry(func() gax.Retryer { return nil }))
	if ctx.Err() != nil || !transport.success {
		return nil, &googleObservedNATProcessError{googleObservedNATFailure()}
	}
	return googleObservedNATJSON(transport.raw)
}

type googleObservedNATHTTP struct {
	base    http.RoundTripper
	target  googleObservedNATTarget
	raw     []byte
	success bool
}

func (t *googleObservedNATHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google original router transport rejected")
	if req == nil || req.URL == nil || !t.target.valid() || req.URL.Scheme != "https" || req.URL.Host != "compute.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != t.target.path() || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" || req.URL.RawQuery != "" {
		return nil, invalid
	}
	projected := req.Clone(req.Context())
	projected.URL.RawQuery = url.Values{"fields": []string{googleObservedNATFields}}.Encode()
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

func googleObservedNATJSON(raw []byte) ([]byte, error) {
	var envelope struct {
		NATs []json.RawMessage `json:"nats"`
	}
	if decodeNetworkProviderJSON(raw, &envelope) != nil {
		return nil, googleObservedNATFailure()
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return nil, googleObservedNATFailure()
	}
	for key := range fields {
		if key != "nats" || bytes.Equal(bytes.TrimSpace(fields[key]), []byte("null")) {
			return nil, googleObservedNATFailure()
		}
	}
	values := make([]json.RawMessage, 0, len(envelope.NATs))
	for _, raw := range envelope.NATs {
		var typed natListWire
		if decodeNetworkProviderJSON(raw, &typed) != nil {
			return nil, googleObservedNATFailure()
		}
		var value map[string]json.RawMessage
		if json.Unmarshal(raw, &value) != nil || value == nil {
			return nil, googleObservedNATFailure()
		}
		for key, v := range value {
			if (key != "name" && key != "natIpAllocateOption" && key != "sourceSubnetworkIpRangesToNat" && key != "natIps" && key != "type") || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
				return nil, googleObservedNATFailure()
			}
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			return nil, googleObservedNATFailure()
		}
		values = append(values, encoded)
	}
	encoded, err := json.Marshal(values)
	if err != nil {
		return nil, googleObservedNATFailure()
	}
	return encoded, nil
}
