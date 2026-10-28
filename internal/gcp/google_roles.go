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
	"github.com/thelostorbital/ctrldb/internal/runner"
	"google.golang.org/api/googleapi"
	iam "google.golang.org/api/iam/v1"
	"google.golang.org/api/option"
)

const googleRolesProjection = "roles(name,deleted),nextPageToken"
const googleRolesEtagsProjection = "roles(name,etag,deleted),nextPageToken"

type googleRoleListWire struct {
	Name    string `json:"name"`
	Deleted bool   `json:"deleted"`
	Etag    string `json:"etag,omitempty"`
}

// Creation admission requires a fresh list, including deleted roles and etags.
func (c *ReadClient) customRolesWithEtags(ctx context.Context, common commandContext) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, googleRolesFailure()
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
	defer cancel()
	if c.googleIdentity == nil {
		return c.run(bounded, "custom role absence", globalArguments(common, "iam", "roles", "list", "--show-deleted", "--format=json(name,etag,deleted)"))
	}
	return c.googleIdentity.customRoleDocuments(bounded, googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}, true)
}

func googleRolesFailure() error {
	return &ReadError{kind: ReadFailureSchema, source: schemaRoles}
}

func (c *ReadClient) customRoles(ctx context.Context, common commandContext) ([]byte, error) {
	if c.googleIdentity == nil {
		return c.run(ctx, schemaRoles, globalArguments(common, "iam", "roles", "list", "--show-deleted", "--format=json(name,deleted)"))
	}
	if ctx == nil || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, googleRolesFailure()
	}
	target := googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}
	result, err := c.reusedReadFor(ctx, "google-custom-roles", target, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.customRoles(bounded, target)
		return runner.Result{Stdout: raw}, err
	})
	return result.Stdout, err
}

func (r *googleIdentityReader) customRoles(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
	return r.customRoleDocuments(ctx, target, false)
}

func (r *googleIdentityReader) customRoleDocuments(ctx context.Context, target googleIdentityTarget, includeEtags bool) ([]byte, error) {
	creds, err := r.identityCredentials(ctx, target)
	if err != nil {
		return nil, err
	}
	defer r.closeIdle()
	identity, err := r.readWithCredentials(ctx, target, creds)
	if err != nil {
		return nil, err
	}
	parent := "projects/" + identity.Project
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleRolesHTTP{base: r.base, parent: parent, includeEtags: includeEtags}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, googleRolesFailure()
	}
	httpClient.Transport = googleReadContextHTTP{ctx: ctx, base: httpClient.Transport}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := iam.NewService(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://iam.googleapis.com/"), option.WithLogger(logger))
	if err != nil {
		return nil, googleRolesFailure()
	}
	// Generated REST Do dispatches once. Traverse pages explicitly so cycles or
	// any partial failure discard the entire observation.
	seenTokens := map[string]bool{"": true}
	seenRoles := map[string]bool{}
	values := make([]googleRoleListWire, 0)
	token := ""
	for {
		page, err := client.Projects.Roles.List(parent).PageSize(300).ShowDeleted(true).View("BASIC").PageToken(token).Fields(googleapi.Field(transport.projection())).Context(ctx).Do()
		if err != nil || page == nil || ctx.Err() != nil {
			return nil, googleRolesFailure()
		}
		for _, item := range page.Roles {
			if item == nil || !strings.HasPrefix(item.Name, parent+"/roles/") || seenRoles[item.Name] {
				return nil, googleRolesFailure()
			}
			seenRoles[item.Name] = true
			value := googleRoleListWire{Name: item.Name, Deleted: item.Deleted}
			if includeEtags {
				value.Etag = item.Etag
			}
			values = append(values, value)
		}
		if page.NextPageToken == "" {
			break
		}
		if seenTokens[page.NextPageToken] {
			return nil, googleRolesFailure()
		}
		seenTokens[page.NextPageToken] = true
		token = page.NextPageToken
	}
	raw, err := json.Marshal(values)
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, googleRolesFailure()
	}
	return raw, nil
}

// This transport has only a single read capability. The documented partial
// response projection is checked before dispatch; strict wire validation
// precedes the generated client's permissive JSON decoder. Total response
// bytes across pages retain the old process output bound.
type googleRolesHTTP struct {
	includeEtags bool
	base         http.RoundTripper
	parent       string
	bytes        int64
}

func (t *googleRolesHTTP) projection() string {
	if t.includeEtags {
		return googleRolesEtagsProjection
	}
	return googleRolesProjection
}

func (t *googleRolesHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	invalid := errors.New("Google custom-role transport rejected")
	if request == nil || request.URL == nil || request.URL.Scheme != "https" || request.URL.Host != "iam.googleapis.com" ||
		request.URL.User != nil || request.URL.Fragment != "" || request.URL.EscapedPath() != "/v1/"+t.parent+"/roles" || request.Method != http.MethodGet ||
		(request.Host != "" && request.Host != request.URL.Host) || request.Context().Err() != nil || (request.Body != nil && request.Body != http.NoBody) || request.Header.Get("If-None-Match") != "" {
		return nil, invalid
	}
	query, queryErr := url.ParseQuery(request.URL.RawQuery)
	if queryErr != nil {
		return nil, invalid
	}
	if query.Get("pageSize") != "300" || query.Get("showDeleted") != "true" || query.Get("view") != "BASIC" || query.Get("fields") != t.projection() || query.Get("alt") != "json" || query.Get("prettyPrint") != "false" {
		return nil, invalid
	}
	for key, values := range query {
		if len(values) != 1 || (key != "pageSize" && key != "fields" && key != "alt" && key != "prettyPrint" && key != "pageToken" && key != "showDeleted" && key != "view") {
			return nil, invalid
		}
	}
	response, err := t.base.RoundTrip(request)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			response.Body.Close()
		}
		return nil, invalid
	}
	remaining := readStdoutLimit - t.bytes
	raw, err := io.ReadAll(io.LimitReader(response.Body, remaining+1))
	_ = response.Body.Close()
	t.bytes += int64(len(raw))
	if err != nil || t.bytes > readStdoutLimit || request.Context().Err() != nil {
		return nil, invalid
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		var page struct {
			Roles         []json.RawMessage `json:"roles"`
			NextPageToken string            `json:"nextPageToken"`
		}
		if decodeVersionJSON(raw, &page) != nil {
			return nil, invalid
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil || fields == nil {
			return nil, invalid
		}
		for _, value := range fields {
			if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				return nil, invalid
			}
		}
		for _, rawRole := range page.Roles {
			var role googleRoleListWire
			var decodeErr error
			if t.includeEtags {
				decodeErr = decodeVersionJSON(rawRole, &role)
			} else {
				var original roleWire
				decodeErr = decodeVersionJSON(rawRole, &original)
				role.Name, role.Deleted = original.Name, original.Deleted
			}
			if decodeErr != nil || !strings.HasPrefix(role.Name, t.parent+"/roles/") {
				return nil, invalid
			}
			var fields map[string]json.RawMessage
			if json.Unmarshal(rawRole, &fields) != nil || fields == nil {
				return nil, invalid
			}
			for _, value := range fields {
				if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
					return nil, invalid
				}
			}
		}
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
