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
	"github.com/thelostorbital/ctrldb/internal/runner"
	resourcemanager "google.golang.org/api/cloudresourcemanager/v1"
	"google.golang.org/api/option"
)

func (c *ReadClient) readProjectAncestry(ctx context.Context, common commandContext, source string) ([]backupAuditAncestor, error) {
	if c.googleIdentity == nil {
		raw, err := c.run(ctx, source, globalArguments(common, "projects", "get-ancestors", common.project, "--format=json"))
		if err != nil {
			return nil, err
		}
		return parseBackupAncestry(raw, common)
	}
	if ctx == nil || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errBackupDeny
	}
	target := googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}
	result, err := c.reusedReadFor(ctx, "google-project-ancestry", target, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.ancestry(bounded, target)
		return runner.Result{Stdout: raw}, err
	})
	if err != nil {
		return nil, err
	}
	return parseBackupAncestry(result.Stdout, common)
}

func (r *googleIdentityReader) ancestry(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
	creds, err := r.identityCredentials(ctx, target)
	if err != nil {
		return nil, err
	}
	defer r.closeIdle()
	identity, err := r.readWithCredentials(ctx, target, creds)
	if err != nil {
		return nil, err
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleAncestryHTTP{base: r.base, common: commandContext{account: identity.Account, project: identity.Project, projectNumber: identity.ProjectNumber}}
	client, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, errBackupDeny
	}
	client.Timeout = 30 * time.Second
	client.CheckRedirect = noGoogleIdentityRedirect
	api, err := resourcemanager.NewService(ctx, option.WithHTTPClient(client), option.WithEndpoint("https://cloudresourcemanager.googleapis.com/"), option.WithLogger(logger))
	if err != nil {
		return nil, errBackupDeny
	}
	// This POST is a single read-only RPC with an empty request. Preserve full
	// provider order and flatten exactly as the existing gcloud command does.
	result, err := api.Projects.GetAncestry(identity.Project, &resourcemanager.GetAncestryRequest{}).Context(ctx).Do()
	if err != nil || result == nil || ctx.Err() != nil || len(transport.canonical) == 0 {
		return nil, errBackupDeny
	}
	return transport.canonical, nil
}

type googleAncestryHTTP struct {
	base      http.RoundTripper
	common    commandContext
	canonical []byte
}

func (t *googleAncestryHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("Google project ancestry transport rejected")
	if req == nil || req.URL == nil || req.URL.Scheme != "https" || req.URL.Host != "cloudresourcemanager.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/v1/projects/"+t.common.project+":getAncestry" || req.Method != http.MethodPost || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || req.Body == nil || !runProjectPattern.MatchString(t.common.project) || !iamUniqueIDPattern.MatchString(t.common.projectNumber) {
		return nil, invalid
	}
	q := req.URL.Query()
	if q.Get("alt") != "json" || q.Get("prettyPrint") != "false" || len(q) != 2 || len(q["alt"]) != 1 || len(q["prettyPrint"]) != 1 {
		return nil, invalid
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, 17))
	closeErr := req.Body.Close()
	if err != nil || closeErr != nil || len(body) > 16 || !bytes.Equal(bytes.TrimSpace(body), []byte("{}")) {
		return nil, invalid
	}
	forwarded := req.Clone(req.Context())
	forwarded.Body = io.NopCloser(bytes.NewReader(body))
	response, err := t.base.RoundTrip(forwarded)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, invalid
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, (256<<10)+1))
	_ = response.Body.Close()
	if err != nil || len(raw) > 256<<10 || req.Context().Err() != nil {
		return nil, invalid
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		var wire struct {
			Ancestors []struct {
				Resource backupAuditAncestor `json:"resourceId"`
			} `json:"ancestor"`
		}
		if decodeVersionJSON(raw, &wire) != nil || !backupAuditExactJSON(raw, "ancestor resourceId id type") {
			return nil, invalid
		}
		items := make([]backupAuditAncestor, 0, len(wire.Ancestors))
		for _, a := range wire.Ancestors {
			items = append(items, a.Resource)
		}
		canonical, err := json.Marshal(items)
		if err != nil {
			return nil, invalid
		}
		if _, err := parseBackupAncestry(canonical, t.common); err != nil {
			return nil, invalid
		}
		t.canonical = canonical
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
