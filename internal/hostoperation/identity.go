// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"time"

	"cloud.google.com/go/compute/metadata"
)

var errHostIdentity = errors.New("local GCE identity unavailable or differs from approved host")

// Use the link-local address directly: neither DNS, proxy environment variables,
// redirects nor caller-supplied endpoints may choose the source of host identity.
// This is a local host binding, not remote attestation of an uncompromised OS.
// https://cloud.google.com/compute/docs/metadata/predefined-metadata-keys
func metadataClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
			// Reuse the connection, never identity responses. Every validation
			// still reads all metadata and applies the original request deadline.
			MaxIdleConns: 2, MaxIdleConnsPerHost: 2, IdleConnTimeout: 30 * time.Second,
			DisableCompression:    true,
			ResponseHeaderTimeout: 2 * time.Second, MaxResponseHeaderBytes: 8192,
		},
		Timeout:       3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func verifyHostIdentity(ctx context.Context, client *http.Client, request Request) error {
	if ctx == nil || client == nil || ctx.Err() != nil {
		return errHostIdentity
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	values := make([]string, 4)
	for i, key := range []string{"project/project-id", "project/numeric-project-id", "instance/zone", "instance/id"} {
		value, err := metadataValue(ctx, client, key)
		if err != nil {
			return errHostIdentity
		}
		values[i] = value
	}
	projectNumber, err := strconv.ParseUint(values[1], 10, 64)
	if err != nil || projectNumber == 0 || strconv.FormatUint(projectNumber, 10) != values[1] || values[0] != request.Project || values[2] != "projects/"+values[1]+"/zones/"+request.Zone || values[3] != request.InstanceID || ctx.Err() != nil {
		return errHostIdentity
	}
	disks, err := metadataValueBounded(ctx, client, "instance/disks/?recursive=true", 4096)
	if err != nil || !matchesAttachments(disks, request) {
		return errHostIdentity
	}
	return nil
}

func metadataValue(ctx context.Context, client *http.Client, key string) (string, error) {
	return metadataValueBounded(ctx, client, key, 256)
}

// metadataValueBounded reads one metadata key through the official metadata
// client. The transport admits only the fixed link-local URL (so a
// GCE_METADATA_HOST override fails closed), sends only the flavor header,
// enforces the response flavor, encoding and size, and admits one request:
// every failure is final, so the client's retry loop never repeats it.
func metadataValueBounded(ctx context.Context, client *http.Client, key string, limit int64) (string, error) {
	if ctx == nil || ctx.Err() != nil || client == nil || key == "" || limit <= 0 {
		return "", errHostIdentity
	}
	transport := &hostMetadataHTTP{client: client, url: "http://169.254.169.254/computeMetadata/v1/" + key, limit: limit}
	hc := &http.Client{Transport: transport, Timeout: client.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	reader := metadata.NewWithOptions(&metadata.Options{Client: hc, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	value, err := reader.GetWithContext(ctx, key)
	if err != nil || !transport.observed || ctx.Err() != nil || value != string(transport.raw) {
		return "", errHostIdentity
	}
	return value, nil
}

type hostMetadataHTTP struct {
	client         *http.Client
	url            string
	limit          int64
	sent, observed bool
	raw            []byte
}

func (t *hostMetadataHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	if request == nil || request.URL == nil || t.sent || request.Context().Err() != nil || request.Method != http.MethodGet || request.Body != nil || request.URL.String() != t.url || (request.Host != "" && request.Host != request.URL.Host) || request.Header.Get("Metadata-Flavor") != "Google" {
		return nil, errHostIdentity
	}
	t.sent = true
	projected, err := http.NewRequestWithContext(request.Context(), http.MethodGet, t.url, nil)
	if err != nil {
		return nil, errHostIdentity
	}
	projected.Header.Set("Metadata-Flavor", "Google")
	response, err := t.client.Do(projected)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, errHostIdentity
	}
	defer func() { _ = response.Body.Close() }()
	flavors := response.Header.Values("Metadata-Flavor")
	if response.StatusCode != http.StatusOK || len(flavors) != 1 || flavors[0] != "Google" || response.Header.Get("Content-Encoding") != "" {
		return nil, errHostIdentity
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, t.limit+1))
	if err != nil || len(data) == 0 || int64(len(data)) > t.limit || response.Body.Close() != nil || request.Context().Err() != nil {
		return nil, errHostIdentity
	}
	t.raw, t.observed = data, true
	return &http.Response{StatusCode: http.StatusOK, Status: response.Status, Proto: response.Proto, ProtoMajor: response.ProtoMajor, ProtoMinor: response.ProtoMinor, Header: response.Header.Clone(), Body: io.NopCloser(bytes.NewReader(data)), ContentLength: int64(len(data)), Request: request}, nil
}
