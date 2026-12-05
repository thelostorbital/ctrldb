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
	billing "cloud.google.com/go/billing/apiv1"
	"cloud.google.com/go/billing/apiv1/billingpb"
	"github.com/googleapis/gax-go/v2"
	"google.golang.org/api/option"
)

// pricingPage retains original REST bytes for canonical SKU evidence; decoded
// protobuf values must never be serialized back into a pricing approval.
func (r *googleIdentityReader) pricingPage(ctx context.Context, target sdkPricingCatalogTarget) ([]byte, error) {
	if !target.valid() {
		return nil, catalogReadError(ReadFailureInvalid)
	}
	identityTarget := googleIdentityTarget{Account: target.Account, Project: target.Project}
	creds, err := r.identityCredentials(ctx, identityTarget)
	if err != nil {
		return nil, err
	}
	defer r.closeIdle()
	if _, err := r.readWithCredentials(ctx, identityTarget, creds); err != nil {
		return nil, err
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googlePricingHTTP{base: r.base, target: target}
	client, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{target.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, catalogReadError(ReadFailureProcess)
	}
	client.Transport = googleReadContextHTTP{ctx: ctx, base: client.Transport}
	client.Timeout = 30 * time.Second
	client.CheckRedirect = noGoogleIdentityRedirect
	catalog, err := billing.NewCloudCatalogRESTClient(ctx, option.WithHTTPClient(client), option.WithEndpoint("https://cloudbilling.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, catalogReadError(ReadFailureProcess)
	}
	defer func() { _ = catalog.Close() }()
	pages := catalog.ListSkus(ctx, &billingpb.ListSkusRequest{Parent: target.Service, CurrencyCode: "USD", PageSize: 5000, PageToken: target.PageToken}, gax.WithRetry(func() gax.Retryer { return nil }))
	if _, _, err := pages.InternalFetch(5000, target.PageToken); err != nil || ctx.Err() != nil || len(transport.raw) == 0 {
		return nil, catalogReadError(ReadFailureProcess)
	}
	return transport.raw, nil
}

type googlePricingHTTP struct {
	base   http.RoundTripper
	target sdkPricingCatalogTarget
	raw    []byte
}

func (t *googlePricingHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	invalid := errors.New("google pricing transport rejected")
	if request == nil || request.URL == nil || request.URL.Scheme != "https" || request.URL.Host != "cloudbilling.googleapis.com" || request.URL.User != nil || request.URL.Fragment != "" ||
		request.URL.EscapedPath() != "/v1/"+t.target.Service+"/skus" || request.Method != http.MethodGet || (request.Host != "" && request.Host != request.URL.Host) || request.Context().Err() != nil {
		return nil, invalid
	}
	query := request.URL.Query()
	if query.Get("pageSize") != "5000" || query.Get("currencyCode") != "USD" || query.Get("pageToken") != t.target.PageToken || query.Get("$alt") != "json;enum-encoding=int" {
		return nil, invalid
	}
	for key, values := range query {
		if len(values) != 1 || (key != "pageSize" && key != "currencyCode" && key != "pageToken" && key != "$alt") {
			return nil, invalid
		}
	}
	// Preserve the existing named enum wire contract and SKU revision hashes.
	projected := request.Clone(request.Context())
	query.Del("$alt")
	query.Set("alt", "json")
	query.Set("prettyPrint", "false")
	projected.URL.RawQuery = query.Encode()
	response, err := t.base.RoundTrip(projected)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, invalid
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, readStdoutLimit+1))
	_ = response.Body.Close()
	if err != nil || len(raw) > readStdoutLimit || request.Context().Err() != nil || response.StatusCode != http.StatusOK {
		return nil, invalid
	}
	t.raw = raw
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
