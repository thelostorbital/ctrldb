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
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	compute "google.golang.org/api/compute/v1"
	"google.golang.org/api/option"
)

var errGoogleDiskResize = errors.New("disk resize outcome unknown; preserve the original response and investigate")

// resizeDiskByID dispatches the closed numeric-ID resize once. With explicit
// ADC it uses the official Compute client (disks.resize with the caller's
// request ID, no retry); without it, the legacy SDK program. The raw
// operation is returned even when the outcome is unknown.
func (c *ReadClient) resizeDiskByID(ctx context.Context, runtime sdkRuntime, target sdkDiskResizeTarget) ([]byte, error) {
	if c == nil || c.boundary == nil || ctx == nil || ctx.Err() != nil || !target.valid() {
		return nil, errGoogleDiskResize
	}
	if c.googleIdentity == nil {
		return c.boundary.resizeDiskByID(ctx, runtime, target)
	}
	return c.googleIdentity.resizeDiskByID(ctx, target)
}

func (r *googleIdentityReader) resizeDiskByID(ctx context.Context, target sdkDiskResizeTarget) ([]byte, error) {
	identity := googleIdentityTarget{Account: target.Account, Project: target.Project}
	creds, err := r.identityCredentials(ctx, identity)
	if err != nil {
		return nil, errGoogleDiskResize
	}
	defer r.closeIdle()
	if _, err = r.readWithCredentials(ctx, identity, creds); err != nil {
		return providerWriteFailure(ctx, errGoogleDeploymentObjectCredentials, "DiskResizeFailureV1"), errGoogleDiskResize
	}
	transport := &googleSingleDispatchHTTP{base: r.base, method: http.MethodPost, host: "compute.googleapis.com", mutation: "all",
		path: "/compute/v1/projects/" + target.Project + "/zones/" + target.Zone + "/disks/" + target.DiskID + "/resize"}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	hc, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{target.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return nil, errGoogleDiskResize
	}
	hc.Timeout = 20 * time.Second
	hc.CheckRedirect = noGoogleIdentityRedirect
	api, err := compute.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://compute.googleapis.com/compute/v1/"), option.WithLogger(logger))
	if err != nil {
		return nil, errGoogleDiskResize
	}
	_, err = api.Disks.Resize(target.Project, target.Zone, target.DiskID, &compute.DisksResizeRequest{SizeGb: target.NewSizeGiB}).RequestId(target.RequestID).Context(ctx).Do()
	if err != nil || len(transport.raw) == 0 {
		if err == nil {
			err = errGoogleDiskResize
		}
		// Unknown outcome: the closed diagnostic is the original evidence.
		return providerWriteFailure(ctx, err, "DiskResizeFailureV1"), errGoogleDiskResize
	}
	return bytes.Clone(transport.raw), nil
}
