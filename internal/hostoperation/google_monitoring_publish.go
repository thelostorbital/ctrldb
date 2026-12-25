// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/walltime"
	monitoring "google.golang.org/api/monitoring/v3"
	"google.golang.org/api/option"
)

// The supported REST client preserves the existing single HTTP mutation and
// strict response contract. No ADC, retry, batching or fallback is introduced.
func googleWriteMonitoringSeries(ctx context.Context, client *http.Client, token escrowToken, project string, body []byte) error {
	if ctx == nil || ctx.Err() != nil || client == nil || client.Transport == nil || token.value == "" || !projectPattern.MatchString(project) || len(body) == 0 || len(body) > 1<<20 || walltime.Now().Add(30*time.Second).After(token.expires) {
		return errMonitoringPublish
	}
	var request monitoring.CreateTimeSeriesRequest
	if json.Unmarshal(body, &request) != nil || len(request.TimeSeries) == 0 || len(request.TimeSeries) > 200 {
		return errMonitoringPublish
	}
	base := *client
	base.Jar = nil
	base.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if base.Timeout <= 0 || base.Timeout > 30*time.Second {
		base.Timeout = 30 * time.Second
	}
	transport := &googleMonitoringPublishHTTP{client: &base, token: token, path: "/v3/projects/" + project + "/timeSeries", body: body}
	hc := &http.Client{Transport: transport, Timeout: base.Timeout, CheckRedirect: base.CheckRedirect}
	api, err := monitoring.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://monitoring.googleapis.com/"), option.WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))))
	if err != nil {
		return errMonitoringPublish
	}
	_, err = api.Projects.TimeSeries.Create("projects/"+project, &request).Context(ctx).Do()
	if err != nil || !transport.complete || ctx.Err() != nil {
		return errMonitoringPublish
	}
	return nil
}

type googleMonitoringPublishHTTP struct {
	client         *http.Client
	token          escrowToken
	path           string
	body           []byte
	sent, complete bool
}

func (t *googleMonitoringPublishHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	if request == nil || request.URL == nil || request.Body == nil || t.sent || request.Context().Err() != nil || walltime.Now().Add(30*time.Second).After(t.token.expires) || request.Method != http.MethodPost || request.URL.Scheme != "https" || request.URL.Host != "monitoring.googleapis.com" || request.URL.User != nil || request.URL.Fragment != "" || request.URL.EscapedPath() != t.path || (request.Host != "" && request.Host != request.URL.Host) {
		return nil, errMonitoringPublish
	}
	q, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil || len(q) != 2 || len(q["alt"]) != 1 || q.Get("alt") != "json" || len(q["prettyPrint"]) != 1 || q.Get("prettyPrint") != "false" {
		return nil, errMonitoringPublish
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, (1<<20)+2))
	_ = request.Body.Close()
	// Verify the official typed request did not drop or alter any metric field,
	// including explicit zero values, timestamps and resource labels.
	if err != nil || len(raw) > (1<<20)+1 || !sameMonitoringBody(raw, t.body) {
		return nil, errMonitoringPublish
	}
	t.sent = true
	projected := request.Clone(request.Context())
	projected.URL.RawQuery = ""
	projected.Header = http.Header{"Authorization": []string{"Bearer " + t.token.value}, "Content-Type": []string{"application/json"}}
	// Keep the previous wire bytes after proving typed serialization equivalent.
	projected.Body = io.NopCloser(bytes.NewReader(t.body))
	projected.ContentLength = int64(len(t.body))
	projected.GetBody = nil
	response, err := t.client.Do(projected)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, errMonitoringPublish
	}
	defer func() { _ = response.Body.Close() }()
	reply, err := io.ReadAll(io.LimitReader(response.Body, 4097))
	if err != nil || response.StatusCode != http.StatusOK || len(reply) > 4096 || strings.TrimSpace(string(reply)) != "{}" || request.Context().Err() != nil {
		return nil, errMonitoringPublish
	}
	t.complete = true
	response.Body = io.NopCloser(bytes.NewReader(reply))
	return response, nil
}

func sameMonitoringBody(a, b []byte) bool {
	var left, right any
	if json.Unmarshal(a, &left) != nil || json.Unmarshal(b, &right) != nil {
		return false
	}
	canonicalLeft, err := json.Marshal(left)
	if err != nil {
		return false
	}
	canonicalRight, err := json.Marshal(right)
	return err == nil && bytes.Equal(canonicalLeft, canonicalRight)
}
