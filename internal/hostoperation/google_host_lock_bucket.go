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
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostlock"
	"github.com/thelostorbital/ctrldb/internal/walltime"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	storage "google.golang.org/api/storage/v1"
)

// The official client owns dispatch; the caller owns strict JSON and original
// bucket identity checks. Its uint64 generation must not be narrowed by the
// client's int64 response model. No ADC, quota project or retry is introduced.
func googleHostLockBucket(ctx context.Context, client *http.Client, token escrowToken, path string, target hostlock.Target) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || client == nil || client.Transport == nil || !target.Valid() || path != "b/"+url.PathEscape(target.Bucket) || token.value == "" || !walltime.Now().Add(30*time.Second).Before(token.expires) {
		return nil, hostlock.ErrUnavailable
	}
	base := *client
	base.Jar = nil
	base.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if base.Timeout <= 0 || base.Timeout > 30*time.Second {
		base.Timeout = 30 * time.Second
	}
	transport := &googleHostLockBucketHTTP{client: &base, token: token, path: "/storage/v1/" + path}
	hc := &http.Client{Transport: transport, Timeout: base.Timeout, CheckRedirect: base.CheckRedirect}
	api, err := storage.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://storage.googleapis.com/storage/v1/"), option.WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))))
	if err != nil {
		return nil, hostlock.ErrUnavailable
	}
	// A completed bounded HTTP observation is authoritative. Generated decoding
	// may reject uint64 generations or unquoted JSON numbers already supported
	// by the domain. Preserve the original bytes for that domain's validation.
	_, _ = api.Buckets.Get(target.Bucket).Fields(googleapi.Field(automationBucketFields)).Context(ctx).Do()
	if ctx.Err() != nil || !transport.observed {
		return nil, hostlock.ErrUnavailable
	}
	return transport.raw, nil
}

type googleHostLockBucketHTTP struct {
	client         *http.Client
	token          escrowToken
	path           string
	sent, observed bool
	raw            []byte
}

func (t *googleHostLockBucketHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	if request == nil || request.URL == nil || t.sent || request.Context().Err() != nil || !walltime.Now().Add(30*time.Second).Before(t.token.expires) || request.Method != http.MethodGet || request.Body != nil || request.URL.Scheme != "https" || request.URL.Host != "storage.googleapis.com" || request.URL.User != nil || request.URL.Fragment != "" || request.URL.EscapedPath() != t.path || (request.Host != "" && request.Host != request.URL.Host) {
		return nil, hostlock.ErrUnavailable
	}
	q, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil || len(q) != 3 || len(q["alt"]) != 1 || q.Get("alt") != "json" || len(q["prettyPrint"]) != 1 || q.Get("prettyPrint") != "false" || len(q["fields"]) != 1 || q.Get("fields") != automationBucketFields {
		return nil, hostlock.ErrUnavailable
	}
	t.sent = true
	projected := request.Clone(request.Context())
	projected.URL.RawQuery = url.Values{"fields": []string{automationBucketFields}}.Encode()
	// Only the original attached-account credential and cache policy reach the
	// provider. Library or context headers cannot change identity or semantics.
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
	raw, err := io.ReadAll(io.LimitReader(response.Body, (16<<10)+1))
	if err != nil || len(raw) > 16<<10 || response.Body.Close() != nil || request.Context().Err() != nil {
		return nil, hostlock.ErrUnavailable
	}
	t.raw, t.observed = raw, true
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
