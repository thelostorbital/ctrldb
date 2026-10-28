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
	"strings"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	resourcemanager "google.golang.org/api/cloudresourcemanager/v3"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
)

type googleTagValuesTarget struct {
	Identity googleIdentityTarget
	Created  bool
	Parent   string
}

func (t googleTagValuesTarget) parent() string { return t.Parent }
func (t googleTagValuesTarget) fields() string {
	if t.Created {
		return "name,shortName,createTime"
	}
	return "name,shortName"
}
func (t googleTagValuesTarget) projection() string {
	return "tagValues(" + t.fields() + "),nextPageToken"
}

func (c *ReadClient) readBackupTagValues(ctx context.Context, common commandContext, parent string, created bool) ([]byte, error) {
	target := googleTagValuesTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, created, parent}
	if ctx == nil || ctx.Err() != nil || !iamUniqueIDPattern.MatchString(common.projectNumber) || !validTagValuesParent(parent) || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errDeploymentBackupStorage
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
	defer cancel()
	if c.googleIdentity == nil {
		return c.run(bounded, "backup tag values", globalArguments(common, "resource-manager", "tags", "values", "list", "--parent="+parent, "--format=json("+target.fields()+")"))
	}
	return c.googleIdentity.tagValues(bounded, target)
}

func (r *googleIdentityReader) tagValues(ctx context.Context, target googleTagValuesTarget) ([]byte, error) {
	if !iamUniqueIDPattern.MatchString(target.Identity.ProjectNumber) || !validTagValuesParent(target.Parent) {
		return nil, errBackupDeny
	}
	creds, err := r.identityCredentials(ctx, target.Identity)
	if err != nil {
		return nil, err
	}
	defer r.closeIdle()
	if _, err = r.readWithCredentials(ctx, target.Identity, creds); err != nil {
		return nil, err
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleTagValuesHTTP{base: r.base, target: target}
	client, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{target.Identity.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return nil, errBackupDeny
	}
	client.Timeout = 30 * time.Second
	client.CheckRedirect = noGoogleIdentityRedirect
	api, err := resourcemanager.NewService(ctx, option.WithHTTPClient(client), option.WithEndpoint("https://cloudresourcemanager.googleapis.com/"), option.WithLogger(logger))
	if err != nil {
		return nil, errBackupDeny
	}
	rows := make([]json.RawMessage, 0)
	seenTokens := map[string]bool{"": true}
	seenNames, seenShort := map[string]bool{}, map[string]bool{}
	for {
		call := api.TagValues.List().Parent(target.parent()).Fields(googleapi.Field(target.projection())).Context(ctx)
		if transport.token != "" {
			call.PageToken(transport.token)
		}
		page, e := call.Do()
		if e != nil || page == nil || ctx.Err() != nil {
			return nil, errBackupDeny
		}
		for _, raw := range transport.rows {
			fields, e := backupTagFields(raw, strings.ReplaceAll(target.fields(), ",", " "))
			name, short := fields["name"], fields["shortName"]
			if e != nil || !backupTagID.MatchString(name) || !strings.HasPrefix(name, "tagValues/") || short == "" || seenNames[name] || seenShort[short] {
				return nil, errBackupDeny
			}
			if target.Created {
				if _, e := time.Parse(time.RFC3339Nano, fields["createTime"]); e != nil {
					return nil, errBackupDeny
				}
			}
			seenNames[name], seenShort[short] = true, true
			rows = append(rows, raw)
		}
		if page.NextPageToken == "" {
			break
		}
		if seenTokens[page.NextPageToken] {
			return nil, errBackupDeny
		}
		seenTokens[page.NextPageToken] = true
		transport.token = page.NextPageToken
	}
	raw, err := json.Marshal(rows)
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, errBackupDeny
	}
	return raw, nil
}

type googleTagValuesHTTP struct {
	base   http.RoundTripper
	target googleTagValuesTarget
	token  string
	bytes  int64
	rows   []json.RawMessage
}

func (t *googleTagValuesHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google tag value list transport rejected")
	if req == nil || req.URL == nil || !validTagValuesParent(t.target.Parent) || !iamUniqueIDPattern.MatchString(t.target.Identity.ProjectNumber) || req.URL.Scheme != "https" || req.URL.Host != "cloudresourcemanager.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/v3/tagValues" || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" {
		return nil, invalid
	}
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || q.Get("parent") != t.target.parent() || q.Get("fields") != t.target.projection() || q.Get("pageToken") != t.token || q.Get("alt") != "json" || q.Get("prettyPrint") != "false" {
		return nil, invalid
	}
	for k, v := range q {
		if len(v) != 1 || (k != "parent" && k != "fields" && k != "pageToken" && k != "alt" && k != "prettyPrint") {
			return nil, invalid
		}
	}
	response, err := t.base.RoundTrip(req)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, invalid
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, readStdoutLimit-t.bytes+1))
	_ = response.Body.Close()
	t.bytes += int64(len(raw))
	if err != nil || t.bytes > readStdoutLimit || req.Context().Err() != nil {
		return nil, invalid
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		var page struct {
			TagValues     []json.RawMessage `json:"tagValues"`
			NextPageToken string            `json:"nextPageToken"`
		}
		var fields map[string]json.RawMessage
		if decodeVersionJSON(raw, &page) != nil || json.Unmarshal(raw, &fields) != nil || fields == nil {
			return nil, invalid
		}
		for k, v := range fields {
			if (k != "tagValues" && k != "nextPageToken") || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
				return nil, invalid
			}
		}
		t.rows = page.TagValues
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}

// Backup values remain bound to the original numeric key recorded by the caller.
func validTagValuesParent(parent string) bool {
	return backupTagID.MatchString(parent) && strings.HasPrefix(parent, "tagKeys/")
}
