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
	iam "google.golang.org/api/iam/v1"
	"google.golang.org/api/option"
)

var errGoogleDeploymentKeys = errors.New("google deployment key observation unavailable")

// List only user-managed key metadata for the original numeric account.
func (c *ReadClient) readDeploymentIdentityKeys(ctx context.Context, common commandContext, uniqueID string, until time.Time) ([]byte, error) {
	target := googleDeploymentIdentityTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, uniqueID}
	if ctx == nil || ctx.Err() != nil || !target.valid() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errIdentityInsert
	}
	return runSettlingRead(ctx, c, until, func(ctx context.Context) ([]byte, error) {
		bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
		defer cancel()
		if c.googleIdentity == nil {
			return c.run(bounded, "original identity user keys", iamServiceAccountKeysArguments(common, uniqueID).arguments)
		}
		return c.googleIdentity.deploymentIdentityKeys(bounded, target)
	})
}

func (r *googleIdentityReader) deploymentIdentityKeys(ctx context.Context, target googleDeploymentIdentityTarget) ([]byte, error) {
	if !target.valid() {
		return nil, errGoogleDeploymentKeys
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
	transport := &googleDeploymentKeysHTTP{base: r.base, target: target}
	client, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{target.Identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, errGoogleDeploymentKeys
	}
	client.Timeout = 30 * time.Second
	client.CheckRedirect = noGoogleIdentityRedirect
	api, err := iam.NewService(ctx, option.WithHTTPClient(client), option.WithEndpoint("https://iam.googleapis.com/"), option.WithLogger(logger))
	if err != nil {
		return nil, errGoogleDeploymentKeys
	}
	// One generated GET per settling attempt; never request public/private key data.
	// Invalid successful documents stop settling instead of being redispatched.
	_, _ = api.Projects.ServiceAccounts.Keys.List(target.name()).KeyTypes("USER_MANAGED").Fields(googleIAMKeysProjection).Context(ctx).Do()
	if ctx.Err() != nil {
		return nil, errGoogleDeploymentKeys
	}
	if !transport.success {
		return nil, errGoogleDeploymentKeys
	}
	var envelope map[string]json.RawMessage
	if decodeNetworkProviderJSON(transport.raw, &envelope) != nil || envelope == nil {
		return nil, errGoogleIAMKeysSchema
	}
	for field := range envelope {
		if field != "keys" {
			return nil, errGoogleIAMKeysSchema
		}
	}
	keys := envelope["keys"]
	if keys == nil {
		return []byte("[]"), nil
	}
	if _, err := iamParseUserManagedKeyCount(keys); err != nil {
		return nil, errGoogleIAMKeysSchema
	}
	return keys, nil
}

type googleDeploymentKeysHTTP struct {
	base    http.RoundTripper
	target  googleDeploymentIdentityTarget
	raw     []byte
	success bool
}

func (t *googleDeploymentKeysHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google deployment key transport rejected")
	if req == nil || req.URL == nil || !t.target.valid() || req.URL.Scheme != "https" || req.URL.Host != "iam.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/v1/"+t.target.name()+"/keys" || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" {
		return nil, invalid
	}
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || q.Get("alt") != "json" || q.Get("prettyPrint") != "false" || q.Get("fields") != googleIAMKeysProjection || q.Get("keyTypes") != "USER_MANAGED" || len(q["keyTypes"]) != 1 || len(q) != 4 || len(q["fields"]) != 1 || len(q["alt"]) != 1 || len(q["prettyPrint"]) != 1 {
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
		t.success = true
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
