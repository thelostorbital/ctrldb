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
	resourcemanager "google.golang.org/api/cloudresourcemanager/v3"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
)

type googleTagMetadataKind string

const (
	googleTagKey   googleTagMetadataKind = "tagKeys"
	googleTagValue googleTagMetadataKind = "tagValues"
)

func (k googleTagMetadataKind) validName(name string) bool {
	return (k == googleTagKey || k == googleTagValue) && backupTagID.MatchString(name) && strings.HasPrefix(name, string(k)+"/")
}

func (k googleTagMetadataKind) fields() string {
	fields := "name,parent,shortName,namespacedName,etag,createTime,updateTime"
	if k == googleTagKey {
		fields += ",purpose,allowedValuesRegex"
	}
	return fields
}

type googleTagMetadataTarget struct {
	Identity googleIdentityTarget
	Kind     googleTagMetadataKind
	Name     string
}

func (c *ReadClient) readTagMetadata(ctx context.Context, common commandContext, kind googleTagMetadataKind, name string) (map[string]string, error) {
	if !kind.validName(name) {
		return nil, errBackupDeny
	}
	var raw []byte
	var err error
	if c.googleIdentity == nil {
		group := "values"
		if kind == googleTagKey {
			group = "keys"
		}
		raw, err = c.run(ctx, "BackupTagMetadataV3", globalArguments(common, "resource-manager", "tags", group, "describe", name, "--format=json("+kind.fields()+")"))
	} else {
		if ctx == nil || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
			return nil, errBackupDeny
		}
		target := googleTagMetadataTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, kind, name}
		result, readErr := c.reusedReadFor(ctx, "google-tag-metadata", target, nil, readDedupWindow, func() (runner.Result, error) {
			bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
			defer cancel()
			body, e := c.googleIdentity.tagMetadata(bounded, target)
			return runner.Result{Stdout: body}, e
		})
		raw, err = result.Stdout, readErr
	}
	if err != nil {
		return nil, errBackupDeny
	}
	return backupTagFields(raw, strings.ReplaceAll(kind.fields(), ",", " "))
}

func (r *googleIdentityReader) tagMetadata(ctx context.Context, target googleTagMetadataTarget) ([]byte, error) {
	if !target.Kind.validName(target.Name) {
		return nil, errBackupDeny
	}
	creds, err := r.identityCredentials(ctx, target.Identity)
	if err != nil {
		return nil, err
	}
	defer r.closeIdle()
	identity, err := r.readWithCredentials(ctx, target.Identity, creds)
	if err != nil {
		return nil, err
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleTagMetadataHTTP{base: r.base, kind: target.Kind, name: target.Name}
	client, err := httptransport.NewClient(&httptransport.Options{
		Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:     http.Header{"X-Goog-User-Project": []string{identity.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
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
	// Keep the original string-only projection, including absent optional fields,
	// for canonical backup evidence. Each generated Get dispatches once.
	if target.Kind == googleTagKey {
		_, err = api.TagKeys.Get(target.Name).Fields(googleapi.Field(target.Kind.fields())).Context(ctx).Do()
	} else {
		_, err = api.TagValues.Get(target.Name).Fields(googleapi.Field(target.Kind.fields())).Context(ctx).Do()
	}
	if err != nil || ctx.Err() != nil || len(transport.raw) == 0 {
		return nil, errBackupDeny
	}
	return transport.raw, nil
}

type googleTagMetadataHTTP struct {
	base http.RoundTripper
	kind googleTagMetadataKind
	name string
	raw  []byte
}

func (t *googleTagMetadataHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("Google tag metadata transport rejected")
	if req == nil || req.URL == nil || !t.kind.validName(t.name) || req.URL.Scheme != "https" || req.URL.Host != "cloudresourcemanager.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/v3/"+t.name || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || (req.Body != nil && req.Body != http.NoBody) {
		return nil, invalid
	}
	q := req.URL.Query()
	if q.Get("fields") != t.kind.fields() || q.Get("alt") != "json" || q.Get("prettyPrint") != "false" || len(q) != 3 || len(q["fields"]) != 1 || len(q["alt"]) != 1 || len(q["prettyPrint"]) != 1 {
		return nil, invalid
	}
	response, err := t.base.RoundTrip(req)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, invalid
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, (64<<10)+1))
	_ = response.Body.Close()
	if err != nil || len(raw) > 64<<10 || req.Context().Err() != nil {
		return nil, invalid
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		fields, err := backupTagFields(raw, strings.ReplaceAll(t.kind.fields(), ",", " "))
		if err != nil || fields["name"] != t.name {
			return nil, invalid
		}
		t.raw = raw
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
