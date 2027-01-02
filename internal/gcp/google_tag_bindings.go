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
	resourcemanager "google.golang.org/api/cloudresourcemanager/v3"
	"google.golang.org/api/option"
)

type googleTagBindingsTarget struct {
	Identity         googleIdentityTarget
	Bucket, Location string
	// Effective asks for every tag that applies to the bucket, inherited ones
	// included, instead of the bindings on the bucket itself.
	Effective bool `json:",omitempty"`
}

func (t googleTagBindingsTarget) collection() string {
	if t.Effective {
		return "effectiveTags"
	}
	return "tagBindings"
}

func (t googleTagBindingsTarget) valid() bool {
	return storageBucketNamePattern.MatchString(t.Bucket) && runRegionPattern.MatchString(t.Location)
}
func (t googleTagBindingsTarget) parent() string {
	return "//storage.googleapis.com/projects/_/buckets/" + t.Bucket
}
func (t googleTagBindingsTarget) host() string {
	return t.Location + "-cloudresourcemanager.googleapis.com"
}

func (c *ReadClient) readTagBindings(ctx context.Context, common commandContext, bucket, location string) ([]byte, error) {
	target := googleTagBindingsTarget{Identity: googleIdentityTarget{common.account, common.project, common.projectNumber}, Bucket: bucket, Location: location}
	return c.readBucketTags(ctx, target)
}

// readEffectiveTags returns every tag that applies to a bucket, by tag key.
func (c *ReadClient) readEffectiveTags(ctx context.Context, common commandContext, bucket, location string) (map[string]string, error) {
	raw, err := c.readBucketTags(ctx, googleTagBindingsTarget{Identity: googleIdentityTarget{common.account, common.project, common.projectNumber}, Bucket: bucket, Location: location, Effective: true})
	if err != nil {
		return nil, err
	}
	return effectiveTagsByKey(raw)
}

func (c *ReadClient) readBucketTags(ctx context.Context, target googleTagBindingsTarget) ([]byte, error) {
	if !target.valid() {
		return nil, errBackupDeny
	}
	if ctx == nil || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errBackupDeny
	}
	result, err := c.reusedReadFor(ctx, "google-"+target.collection(), target, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, e := c.googleIdentity.tagBindings(bounded, target)
		return runner.Result{Stdout: raw}, e
	})
	return result.Stdout, err
}

func (r *googleIdentityReader) tagBindings(ctx context.Context, target googleTagBindingsTarget) ([]byte, error) {
	if !target.valid() {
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
	transport := &googleTagBindingsHTTP{base: r.base, target: target}
	client, err := httptransport.NewClient(&httptransport.Options{
		Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:     http.Header{"X-Goog-User-Project": []string{identity.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, errBackupDeny
	}
	client.Timeout = 30 * time.Second
	client.CheckRedirect = noGoogleIdentityRedirect
	api, err := resourcemanager.NewService(ctx, option.WithHTTPClient(client), option.WithEndpoint("https://"+target.host()+"/"), option.WithLogger(logger))
	if err != nil {
		return nil, errBackupDeny
	}
	// No projection: the original command requested complete binding records.
	// Preserve their raw string fields and validate provider shapes independently
	// of the generated permissive decoder. Each page dispatches exactly once.
	values := make([]json.RawMessage, 0)
	seenTokens := map[string]bool{"": true}
	seenValues := map[string]bool{}
	for {
		next := ""
		if target.Effective {
			page, e := api.EffectiveTags.List().Parent(target.parent()).PageToken(transport.token).Context(ctx).Do()
			if e != nil || page == nil || ctx.Err() != nil {
				return nil, errBackupDeny
			}
			next = page.NextPageToken
			values = append(values, transport.bindings...)
		} else {
			page, e := api.TagBindings.List().Parent(target.parent()).PageToken(transport.token).Context(ctx).Do()
			if e != nil || page == nil || ctx.Err() != nil {
				return nil, errBackupDeny
			}
			next = page.NextPageToken
		}
		for _, raw := range transport.bindings {
			if target.Effective {
				break // effectiveTagsByKey checks these rows.
			}
			fields, e := backupTagFields(raw, "name parent tagValue tagValueNamespacedName")
			id := fields["tagValue"]
			if e != nil || !backupTagID.MatchString(id) || !strings.HasPrefix(id, "tagValues/") || fields["parent"] != target.parent() || fields["name"] != "tagBindings/"+url.PathEscape(target.parent())+"/"+id || seenValues[id] {
				return nil, errBackupDeny
			}
			seenValues[id] = true
			values = append(values, raw)
		}
		if next == "" {
			break
		}
		if seenTokens[next] {
			return nil, errBackupDeny
		}
		seenTokens[next] = true
		transport.token = next
	}
	raw, err := json.Marshal(values)
	if err != nil || int64(len(raw)) > readStdoutLimit || ctx.Err() != nil {
		return nil, errBackupDeny
	}
	return raw, nil
}

type googleTagBindingsHTTP struct {
	base     http.RoundTripper
	target   googleTagBindingsTarget
	token    string
	bytes    int64
	bindings []json.RawMessage
}

func (t *googleTagBindingsHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google tag binding transport rejected")
	if req == nil || req.URL == nil || !t.target.valid() || req.URL.Scheme != "https" || req.URL.Host != t.target.host() || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/v3/"+t.target.collection() || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || (req.Body != nil && req.Body != http.NoBody) {
		return nil, invalid
	}
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || q.Get("parent") != t.target.parent() || q.Get("pageToken") != t.token || q.Get("alt") != "json" || q.Get("prettyPrint") != "false" {
		return nil, invalid
	}
	for key, values := range q {
		if len(values) != 1 || (key != "parent" && key != "pageToken" && key != "alt" && key != "prettyPrint") {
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
			TagBindings   []json.RawMessage `json:"tagBindings"`
			EffectiveTags []json.RawMessage `json:"effectiveTags"`
			NextPageToken string            `json:"nextPageToken"`
		}
		var fields map[string]json.RawMessage
		if decodeVersionJSON(raw, &page) != nil || json.Unmarshal(raw, &fields) != nil || fields == nil {
			return nil, invalid
		}
		for key, value := range fields {
			if (key != t.target.collection() && key != "nextPageToken") || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				return nil, invalid
			}
		}
		t.bindings = page.TagBindings
		if t.target.Effective {
			t.bindings = page.EffectiveTags
		}
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
