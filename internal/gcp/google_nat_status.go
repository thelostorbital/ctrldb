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

const googleNATStatusFields = "result(network,natStatus(name,minExtraNatIpsNeeded))"

func googleNATStatusFailure() error {
	return &ReadError{kind: ReadFailureSchema, source: "NAT status"}
}

type googleNATStatusProcessError struct{ error }

func (e *googleNATStatusProcessError) Unwrap() error { return e.error }

type googleNATStatusTarget struct {
	Identity googleIdentityTarget
	Name     string
	Region   string
}

func (t googleNATStatusTarget) valid() bool {
	return accountPattern.MatchString(t.Identity.Account) && iamProjectIDPattern.MatchString(t.Identity.Project) && iamUniqueIDPattern.MatchString(t.Identity.ProjectNumber) && (networkNamePattern.MatchString(t.Name) || validNetworkID(t.Name)) && networkRegionPattern.MatchString(t.Region)
}

func (t googleNATStatusTarget) path() string {
	return "/compute/v1/projects/" + t.Identity.Project + "/regions/" + t.Region + "/routers/" + t.Name + "/getRouterStatus"
}

func (r *googleIdentityReader) natStatus(ctx context.Context, target googleNATStatusTarget) ([]byte, error) {
	if !target.valid() {
		return nil, googleNATStatusFailure()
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
	transport := &googleNATStatusHTTP{base: r.base, target: target}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{target.Identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, googleNATStatusFailure()
	}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := compute.NewRoutersRESTClient(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, googleNATStatusFailure()
	}
	defer func() { _ = client.Close() }()
	// Match the SDK named router status request without protobuf default coercion.
	// Preserve the raw projection for the unchanged domain parser.
	_, _ = client.GetRouterStatus(ctx, &computepb.GetRouterStatusRouterRequest{Project: target.Identity.Project, Region: target.Region, Router: target.Name}, gax.WithRetry(func() gax.Retryer { return nil }))
	if ctx.Err() != nil || !transport.success {
		return nil, &googleNATStatusProcessError{googleNATStatusFailure()}
	}
	return googleNATStatusJSON(transport.raw)
}

type googleNATStatusHTTP struct {
	base    http.RoundTripper
	target  googleNATStatusTarget
	raw     []byte
	success bool
}

func (t *googleNATStatusHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google NAT status transport rejected")
	if req == nil || req.URL == nil || !t.target.valid() || req.URL.Scheme != "https" || req.URL.Host != "compute.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != t.target.path() || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" || req.URL.RawQuery != "" {
		return nil, invalid
	}
	projected := req.Clone(req.Context())
	projected.URL.RawQuery = url.Values{"fields": []string{googleNATStatusFields}}.Encode()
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

func googleNATStatusJSON(raw []byte) ([]byte, error) {
	var typed routerStatusWire
	if decodeNetworkProviderJSON(raw, &typed) != nil {
		return nil, googleNATStatusFailure()
	}
	var root map[string]json.RawMessage
	if json.Unmarshal(raw, &root) != nil || root == nil {
		return nil, googleNATStatusFailure()
	}
	for key, value := range root {
		if key != "result" || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return nil, googleNATStatusFailure()
		}
		var result map[string]json.RawMessage
		if json.Unmarshal(value, &result) != nil || result == nil {
			return nil, googleNATStatusFailure()
		}
		for key, value := range result {
			if (key != "network" && key != "natStatus") || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				return nil, googleNATStatusFailure()
			}
			if key != "natStatus" {
				continue
			}
			var nats []map[string]json.RawMessage
			if json.Unmarshal(value, &nats) != nil {
				return nil, googleNATStatusFailure()
			}
			for _, nat := range nats {
				if nat == nil {
					return nil, googleNATStatusFailure()
				}
				for key, value := range nat {
					if (key != "name" && key != "minExtraNatIpsNeeded") || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
						return nil, googleNATStatusFailure()
					}
				}
			}
		}
	}
	return raw, nil
}
