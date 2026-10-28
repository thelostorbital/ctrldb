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
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	iam "google.golang.org/api/iam/v1"
	"google.golang.org/api/option"
)

var errGoogleIAMKeysSchema = errors.New("google IAM key schema invalid")

var errGoogleIAMKeys = errors.New("google IAM key observation unavailable")

const googleIAMKeysProjection = "keys(name,keyType)"

// Read only user-managed key metadata after the account identity and disabled
// checks. Keep the existing key parser and rejection outside the transport.
func (client *IAMClient) readAccountKeysDocument(ctx context.Context, common commandContext, email string) ([]byte, error) {
	if client.googleIdentity == nil {
		return client.run(ctx, iamServiceAccountKeysArguments(common, email), true)
	}
	target := googleIAMAccountTarget{Identity: googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}, Email: email}
	if ctx == nil || ctx.Err() != nil || !target.valid() || client.commandTimeout <= 0 || client.commandTimeout > iamMaxCommandTimeout {
		return nil, iamError(IAMFailureInvalid, iamSchemaServiceAccountKeys)
	}
	bounded, cancel := context.WithTimeout(ctx, client.commandTimeout)
	defer cancel()
	raw, err := client.googleIdentity.iamAccountKeysDocument(bounded, target)
	if errors.Is(err, errGoogleIAMKeysSchema) && bounded.Err() == nil {
		return nil, iamError(IAMFailureSchema, iamSchemaServiceAccountKeys)
	}
	if err != nil || bounded.Err() != nil {
		return nil, iamError(IAMFailureProcess, iamSchemaServiceAccountKeys)
	}
	return raw, nil
}

func (r *googleIdentityReader) iamAccountKeysDocument(ctx context.Context, target googleIAMAccountTarget) ([]byte, error) {
	if !target.valid() {
		return nil, errGoogleIAMKeys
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
	transport := &googleIAMKeysHTTP{base: r.base, target: target}
	client, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{target.Identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, errGoogleIAMKeys
	}
	client.Timeout = 30 * time.Second
	client.CheckRedirect = noGoogleIdentityRedirect
	api, err := iam.NewService(ctx, option.WithHTTPClient(client), option.WithEndpoint("https://iam.googleapis.com/"), option.WithLogger(logger))
	if err != nil {
		return nil, errGoogleIAMKeys
	}
	// One generated GET, no retries or cache; never request key material.
	account, err := api.Projects.ServiceAccounts.Keys.List(target.name()).KeyTypes("USER_MANAGED").Fields(googleIAMKeysProjection).Context(ctx).Do()
	if err != nil || account == nil || ctx.Err() != nil || len(transport.raw) == 0 {
		return nil, errGoogleIAMKeys
	}
	var envelope struct {
		Keys json.RawMessage `json:"keys"`
	}
	if err := decodeNetworkProviderJSON(transport.raw, &envelope); err != nil {
		return nil, errGoogleIAMKeysSchema
	}
	// The provider omits an empty repeated field. Explicit null is not an array.
	if envelope.Keys == nil {
		return []byte("[]"), nil
	}
	if _, err := iamParseUserManagedKeyCount(envelope.Keys); err != nil {
		return nil, errGoogleIAMKeysSchema
	}
	return envelope.Keys, nil
}

type googleIAMKeysHTTP struct {
	base   http.RoundTripper
	target googleIAMAccountTarget
	raw    []byte
}

func (t *googleIAMKeysHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google IAM key transport rejected")
	if req == nil || req.URL == nil || !t.target.valid() || req.URL.Scheme != "https" || req.URL.Host != "iam.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/v1/"+t.target.name()+"/keys" || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || req.Header.Get("If-None-Match") != "" {
		return nil, invalid
	}
	q := req.URL.Query()
	if q.Get("alt") != "json" || q.Get("prettyPrint") != "false" || q.Get("fields") != googleIAMKeysProjection || q.Get("keyTypes") != "USER_MANAGED" || len(q["keyTypes"]) != 1 || len(q) != 4 || len(q["fields"]) != 1 || len(q["alt"]) != 1 || len(q["prettyPrint"]) != 1 {
		return nil, invalid
	}
	response, err := t.base.RoundTrip(req)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, invalid
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, iamStdoutLimit+1))
	_ = response.Body.Close()
	if err != nil || len(raw) > iamStdoutLimit || req.Context().Err() != nil {
		return nil, invalid
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		t.raw = raw
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
