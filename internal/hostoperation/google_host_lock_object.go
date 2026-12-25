// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostlock"
	"github.com/thelostorbital/ctrldb/internal/walltime"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	storage "google.golang.org/api/storage/v1"
)

// googleHostLockObject reads the lock object's metadata through the official
// storage client. The caller keeps strict JSON and identity checks; the raw
// response is preserved because generated decoding narrows uint64 numbers.
func googleHostLockObject(ctx context.Context, client *http.Client, token escrowToken, path string, target hostlock.Target) ([]byte, error) {
	if !googleHostLockObjectAdmitted(ctx, client, token, path, target) {
		return nil, hostlock.ErrUnavailable
	}
	transport := &googleHostLockObjectHTTP{token: token, target: target, query: url.Values{"fields": {automationLockFields}}, sdkQuery: url.Values{"alt": {"json"}, "prettyPrint": {"false"}, "fields": {automationLockFields}}, limit: 16 << 10}
	api, err := googleHostLockStorage(ctx, client, transport)
	if err != nil {
		return nil, hostlock.ErrUnavailable
	}
	_, _ = api.Objects.Get(target.Bucket, target.ObjectName()).Fields(googleapi.Field(automationLockFields)).Context(ctx).Do()
	if ctx.Err() != nil || !transport.observed {
		return nil, hostlock.ErrUnavailable
	}
	return transport.raw, nil
}

// googleHostLockMedia downloads the exact observed generation, conditioned on
// both its generation and metageneration, through the official storage client.
func googleHostLockMedia(ctx context.Context, client *http.Client, token escrowToken, path string, target hostlock.Target, generation, metageneration string) ([]byte, error) {
	g, gErr := strconv.ParseInt(generation, 10, 64)
	m, mErr := strconv.ParseInt(metageneration, 10, 64)
	if gErr != nil || mErr != nil || g <= 0 || m <= 0 || strconv.FormatInt(g, 10) != generation || strconv.FormatInt(m, 10) != metageneration || !googleHostLockObjectAdmitted(ctx, client, token, path, target) {
		return nil, hostlock.ErrUnavailable
	}
	query := url.Values{"alt": {"media"}, "generation": {generation}, "ifGenerationMatch": {generation}, "ifMetagenerationMatch": {metageneration}}
	sdkQuery := url.Values{"alt": {"media"}, "prettyPrint": {"false"}, "generation": {generation}, "ifGenerationMatch": {generation}, "ifMetagenerationMatch": {metageneration}}
	transport := &googleHostLockObjectHTTP{token: token, target: target, query: query, sdkQuery: sdkQuery, limit: 64 << 10}
	api, err := googleHostLockStorage(ctx, client, transport)
	if err != nil {
		return nil, hostlock.ErrUnavailable
	}
	response, err := api.Objects.Get(target.Bucket, target.ObjectName()).Generation(g).IfGenerationMatch(g).IfMetagenerationMatch(m).Context(ctx).Download()
	if err == nil && response != nil && response.Body != nil {
		_ = response.Body.Close()
	}
	if ctx.Err() != nil || !transport.observed {
		return nil, hostlock.ErrUnavailable
	}
	return transport.raw, nil
}

func googleHostLockObjectAdmitted(ctx context.Context, client *http.Client, token escrowToken, path string, target hostlock.Target) bool {
	return ctx != nil && ctx.Err() == nil && client != nil && client.Transport != nil && target.Valid() && path == "b/"+url.PathEscape(target.Bucket)+"/o/"+url.PathEscape(target.ObjectName()) && token.value != "" && walltime.Now().Add(30*time.Second).Before(token.expires)
}

// No ADC, quota project or retry is introduced: the attached-account token is
// the only credential and the transport admits a single request.
func googleHostLockStorage(ctx context.Context, client *http.Client, transport *googleHostLockObjectHTTP) (*storage.Service, error) {
	base := *client
	base.Jar = nil
	base.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if base.Timeout <= 0 || base.Timeout > 30*time.Second {
		base.Timeout = 30 * time.Second
	}
	transport.client = &base
	hc := &http.Client{Transport: transport, Timeout: base.Timeout, CheckRedirect: base.CheckRedirect}
	return storage.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://storage.googleapis.com/storage/v1/"), option.WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))))
}

type googleHostLockObjectHTTP struct {
	client          *http.Client
	token           escrowToken
	target          hostlock.Target
	query, sdkQuery url.Values
	limit           int64
	sent, observed  bool
	raw             []byte
}

func (t *googleHostLockObjectHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	if request == nil || request.URL == nil {
		return nil, hostlock.ErrUnavailable
	}
	prefix := "/storage/v1/b/" + t.target.Bucket + "/o/"
	escapedObject, objectPath := strings.CutPrefix(request.URL.EscapedPath(), prefix)
	if t.sent || request.Context().Err() != nil || !walltime.Now().Add(30*time.Second).Before(t.token.expires) || request.Method != http.MethodGet || request.Body != nil || request.URL.Scheme != "https" || request.URL.Host != "storage.googleapis.com" || request.URL.User != nil || request.URL.Fragment != "" || !objectPath || escapedObject == "" || strings.Contains(escapedObject, "/") || request.URL.Path != prefix+t.target.ObjectName() || (request.Host != "" && request.Host != request.URL.Host) {
		return nil, hostlock.ErrUnavailable
	}
	q, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil || q.Encode() != t.sdkQuery.Encode() {
		return nil, hostlock.ErrUnavailable
	}
	t.sent = true
	projected := request.Clone(request.Context())
	// Send the previous wire query and only the attached-account credential and
	// cache policy; library or context headers cannot change identity or semantics.
	projected.URL.RawQuery = t.query.Encode()
	projected.Header = http.Header{"Authorization": []string{"Bearer " + t.token.value}, "Cache-Control": []string{"no-cache"}}
	response, err := t.client.Do(projected)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, hostlock.ErrUnavailable
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Encoding") != "" {
		return nil, hostlock.ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, t.limit+1))
	if err != nil || int64(len(raw)) > t.limit || response.Body.Close() != nil || request.Context().Err() != nil {
		return nil, hostlock.ErrUnavailable
	}
	t.raw, t.observed = raw, true
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
