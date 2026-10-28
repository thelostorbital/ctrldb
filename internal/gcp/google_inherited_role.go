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
	"strings"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	"github.com/thelostorbital/ctrldb/internal/runner"
	iam "google.golang.org/api/iam/v1"
	"google.golang.org/api/option"
)

type googleInheritedRoleTarget struct {
	Identity           googleIdentityTarget
	Name, Organization string
}

func (t googleInheritedRoleTarget) valid() bool {
	// Reuse the existing scope validator, never its command representation.
	_, err := inheritedRoleArguments(commandContext{account: t.Identity.Account, project: t.Identity.Project}, t.Name, t.Organization)
	return err == nil
}

func (c *ReadClient) googleInheritedRole(ctx context.Context, common commandContext, name, organization string) (IAMRoleObservation, error) {
	target := googleInheritedRoleTarget{googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}, name, organization}
	if !target.valid() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return IAMRoleObservation{}, errInheritedRole
	}
	// Match the existing stable role-read invalidation categories and lifetime.
	result, err := c.reusedRead(ctx, "google-inherited-role", target, []string{"iam", "escrow"}, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.inheritedRole(bounded, target)
		return runner.Result{Stdout: raw}, err
	})
	if err != nil {
		return IAMRoleObservation{}, err
	}
	return parseInheritedRole(result.Stdout, name)
}

func (r *googleIdentityReader) inheritedRole(ctx context.Context, target googleInheritedRoleTarget) ([]byte, error) {
	if !target.valid() {
		return nil, errInheritedRole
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
	transport := &googleInheritedRoleHTTP{base: r.base, target: target}
	client, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{target.Identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, errInheritedRole
	}
	client.Timeout = 30 * time.Second
	client.CheckRedirect = noGoogleIdentityRedirect
	api, err := iam.NewService(ctx, option.WithHTTPClient(client), option.WithEndpoint("https://iam.googleapis.com/"), option.WithLogger(logger))
	if err != nil {
		return nil, errInheritedRole
	}
	// Preserve the full Role response and let the existing strict parser check
	// every field. Each generated Get dispatches once; no conditional cache or
	// default-valued protobuf reconstruction can hide missing evidence.
	var role *iam.Role
	switch {
	case strings.HasPrefix(target.Name, "roles/"):
		role, err = api.Roles.Get(target.Name).Context(ctx).Do()
	case strings.HasPrefix(target.Name, "projects/"):
		role, err = api.Projects.Roles.Get(target.Name).Context(ctx).Do()
	default:
		role, err = api.Organizations.Roles.Get(target.Name).Context(ctx).Do()
	}
	if err != nil || role == nil || ctx.Err() != nil || len(transport.raw) == 0 {
		return nil, errInheritedRole
	}
	return transport.raw, nil
}

type googleInheritedRoleHTTP struct {
	base   http.RoundTripper
	target googleInheritedRoleTarget
	raw    []byte
}

func (t *googleInheritedRoleHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("Google inherited-role transport rejected")
	if req == nil || req.URL == nil || !t.target.valid() || req.URL.Scheme != "https" || req.URL.Host != "iam.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/v1/"+t.target.Name || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || req.Header.Get("If-None-Match") != "" {
		return nil, invalid
	}
	q := req.URL.Query()
	if q.Get("alt") != "json" || q.Get("prettyPrint") != "false" || len(q) != 2 || len(q["alt"]) != 1 || len(q["prettyPrint"]) != 1 {
		return nil, invalid
	}
	response, err := t.base.RoundTrip(req)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, invalid
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, (2<<20)+1))
	_ = response.Body.Close()
	if err != nil || len(raw) > 2<<20 || req.Context().Err() != nil {
		return nil, invalid
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		if _, err := parseInheritedRole(raw, t.target.Name); err != nil {
			return nil, invalid
		}
		t.raw = raw
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
