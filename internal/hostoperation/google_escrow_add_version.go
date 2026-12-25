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
	"time"

	secretmanager "cloud.google.com/go/secretmanager/apiv1"
	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"github.com/googleapis/gax-go/v2"
	"github.com/thelostorbital/ctrldb/internal/walltime"
	"google.golang.org/api/option"
)

func googleAddEscrowVersion(ctx context.Context, client *http.Client, parent, projectNumber string, token escrowToken, value []byte, checksum string, body io.ReadCloser, length int64) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || client == nil || client.Transport == nil || !validEscrowParent(parent, projectNumber) || token.value == "" || !walltime.Now().Add(30*time.Second).Before(token.expires) || body == nil || len(value) == 0 || len(value) > 16<<10 || length <= 0 || length > 32<<10 {
		return nil, errEscrow
	}
	crc, err := strconv.ParseInt(checksum, 10, 64)
	if err != nil || crc < 0 || crc > 1<<32-1 || strconv.FormatInt(crc, 10) != checksum {
		return nil, errEscrow
	}
	base := *client
	base.Jar = nil
	base.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if base.Timeout <= 0 || base.Timeout > 30*time.Second {
		base.Timeout = 30 * time.Second
	}
	// Keep the payload in closures rather than diagnostic-friendly transport
	// fields. The caller owns and clears the original value and encoded body.
	matches := func(raw []byte) bool {
		return matchingGoogleEscrowPayload(raw, parent, value, checksum)
	}
	transport := &googleEscrowAddVersionHTTP{client: &base, token: token, path: "/v1/" + parent + ":addVersion", matches: matches, body: body, length: length}
	hc := &http.Client{Transport: transport, Timeout: base.Timeout, CheckRedirect: base.CheckRedirect}
	api, err := secretmanager.NewRESTClient(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://secretmanager.googleapis.com"), option.WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))))
	if err != nil {
		return nil, errEscrow
	}
	defer func() { _ = api.Close() }()
	// Never retry this non-idempotent mutation. A captured complete response
	// remains evidence after cancellation, independently of generated decoding.
	_, _ = api.AddSecretVersion(ctx, &secretmanagerpb.AddSecretVersionRequest{Parent: parent, Payload: &secretmanagerpb.SecretPayload{Data: value, DataCrc32C: &crc}}, gax.WithRetry(func() gax.Retryer { return nil }))
	if !transport.observed {
		return nil, errEscrow
	}
	return transport.raw, nil
}

type googleEscrowAddVersionHTTP struct {
	client         *http.Client
	token          escrowToken
	path           string
	matches        func([]byte) bool
	body           io.ReadCloser
	length         int64
	sent, observed bool
	raw            []byte
}

func (t *googleEscrowAddVersionHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	if request == nil || request.URL == nil || request.Body == nil || t.sent || request.Context().Err() != nil || !walltime.Now().Add(30*time.Second).Before(t.token.expires) || request.Method != http.MethodPost || request.URL.Scheme != "https" || request.URL.Host != "secretmanager.googleapis.com" || request.URL.User != nil || request.URL.Fragment != "" || request.URL.EscapedPath() != t.path || (request.Host != "" && request.Host != request.URL.Host) {
		return nil, errEscrow
	}
	q, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil || len(q) != 1 || len(q["$alt"]) != 1 || q.Get("$alt") != "json;enum-encoding=int" {
		return nil, errEscrow
	}
	generated, err := io.ReadAll(io.LimitReader(request.Body, (32<<10)+1))
	_ = request.Body.Close()
	valid := err == nil && len(generated) <= 32<<10 && t.matches(generated)
	clear(generated)
	if !valid || request.Context().Err() != nil || !walltime.Now().Add(30*time.Second).Before(t.token.expires) {
		return nil, errEscrow
	}
	t.sent = true
	projected := request.Clone(request.Context())
	// Preserve the original named-enum response and payload-only JSON request.
	// The validated parent already appears in the exact fixed endpoint.
	projected.URL.RawQuery = ""
	projected.Header = http.Header{"Authorization": []string{"Bearer " + t.token.value}, "Content-Type": []string{"application/json"}}
	projected.Body = t.body
	projected.ContentLength = t.length
	projected.GetBody = nil
	response, err := t.client.Do(projected)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, errEscrow
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Encoding") != "" {
		return nil, errEscrow
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, (32<<10)+1))
	if err != nil || len(raw) > 32<<10 || response.Body.Close() != nil {
		return nil, errEscrow
	}
	// Do not reject a complete acknowledgement because cancellation arrived
	// after the write. Strict identity/state parsing occurs in the caller.
	t.raw, t.observed = raw, true
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}

func matchingGoogleEscrowPayload(raw []byte, parent string, value []byte, checksum string) bool {
	var wire struct {
		Parent  string `json:"parent"`
		Payload struct {
			Data []byte `json:"data"`
			CRC  string `json:"dataCrc32c"`
		} `json:"payload"`
	}
	defer func() { clear(wire.Payload.Data) }()
	return escrowDecode(raw, &wire, "parent payload data dataCrc32c") && wire.Parent == parent && bytes.Equal(wire.Payload.Data, value) && wire.Payload.CRC == checksum
}
