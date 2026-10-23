// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"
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
func metadataValueBounded(ctx context.Context, client *http.Client, key string, limit int64) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://169.254.169.254/computeMetadata/v1/"+key, nil)
	if err != nil {
		return "", errHostIdentity
	}
	req.Header.Set("Metadata-Flavor", "Google")
	resp, err := client.Do(req)
	if err != nil {
		return "", errHostIdentity
	}
	defer func() { _ = resp.Body.Close() }()
	flavors := resp.Header.Values("Metadata-Flavor")
	if resp.StatusCode != http.StatusOK || len(flavors) != 1 || flavors[0] != "Google" || resp.Header.Get("Content-Encoding") != "" {
		return "", errHostIdentity
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(data) == 0 || int64(len(data)) > limit || resp.Body.Close() != nil || ctx.Err() != nil {
		return "", errHostIdentity
	}
	return string(data), nil
}
