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
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	compute "google.golang.org/api/compute/v1"
	"google.golang.org/api/option"
)

var errGoogleComputeDelete = errors.New("numeric deletion outcome unknown; preserve the original response and investigate")

// computeDeleteByID dispatches one numeric-ID Compute delete through a
// transport that admits exactly that request (path fixed by the caller's
// closed target), with the caller's request ID and no retry. It returns the
// raw operation, or the closed failure diagnostic when the outcome is unknown.
func (r *googleIdentityReader) computeDeleteByID(ctx context.Context, identity googleIdentityTarget, path, schema string, call func(*compute.Service) error) ([]byte, error) {
	creds, err := r.identityCredentials(ctx, identity)
	if err != nil {
		return nil, errGoogleComputeDelete
	}
	defer r.closeIdle()
	if _, err = r.readWithCredentials(ctx, identity, creds); err != nil {
		return providerWriteFailure(ctx, errGoogleDeploymentObjectCredentials, schema), errGoogleComputeDelete
	}
	transport := &googleSingleDispatchHTTP{base: r.base, method: http.MethodDelete, host: "compute.googleapis.com", path: path}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	hc, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{identity.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return nil, errGoogleComputeDelete
	}
	hc.Timeout = 20 * time.Second
	hc.CheckRedirect = noGoogleIdentityRedirect
	api, err := compute.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://compute.googleapis.com/compute/v1/"), option.WithLogger(logger))
	if err != nil {
		return nil, errGoogleComputeDelete
	}
	if err = call(api); err != nil || len(transport.raw) == 0 {
		if err == nil {
			err = errGoogleComputeDelete
		}
		return providerWriteFailure(ctx, err, schema), errGoogleComputeDelete
	}
	return bytes.Clone(transport.raw), nil
}

func (r *googleIdentityReader) deleteNetworkByID(ctx context.Context, target sdkNetworkDeleteIDTarget) ([]byte, error) {
	if !target.valid() {
		return nil, errGoogleComputeDelete
	}
	return r.computeDeleteByID(ctx, googleIdentityTarget{Account: target.Account, Project: target.Project},
		"/compute/v1/projects/"+target.Project+"/global/networks/"+target.NetworkID, "NetworkDeleteFailureV1",
		func(api *compute.Service) error {
			_, err := api.Networks.Delete(target.Project, target.NetworkID).RequestId(target.RequestID).Context(ctx).Do()
			return err
		})
}

func (r *googleIdentityReader) deleteSubnetByID(ctx context.Context, target sdkSubnetDeleteIDTarget) ([]byte, error) {
	if !target.valid() {
		return nil, errGoogleComputeDelete
	}
	return r.computeDeleteByID(ctx, googleIdentityTarget{Account: target.Account, Project: target.Project},
		"/compute/v1/projects/"+target.Project+"/regions/"+target.Region+"/subnetworks/"+target.SubnetID, "SubnetDeleteFailureV1",
		func(api *compute.Service) error {
			_, err := api.Subnetworks.Delete(target.Project, target.Region, target.SubnetID).RequestId(target.RequestID).Context(ctx).Do()
			return err
		})
}

// insertFirewall dispatches one reviewed firewall insert: the closed body is
// decoded strictly into the generated Firewall (unknown fields refused, as the
// legacy message conversion did), attached to the network by numeric ID, and
// sent once with the caller's request ID. Unchanged response parsing applies.
func (r *googleIdentityReader) insertFirewall(ctx context.Context, account, project, requestID, networkID string, body json.RawMessage, schema string) ([]byte, error) {
	var firewall compute.Firewall
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&firewall) != nil || decoder.More() {
		return nil, errGoogleComputeDelete
	}
	firewall.Network = "projects/" + project + "/global/networks/" + networkID
	identity := googleIdentityTarget{Account: account, Project: project}
	creds, err := r.identityCredentials(ctx, identity)
	if err != nil {
		return nil, errGoogleComputeDelete
	}
	defer r.closeIdle()
	if _, err = r.readWithCredentials(ctx, identity, creds); err != nil {
		return providerWriteFailure(ctx, errGoogleDeploymentObjectCredentials, schema), errGoogleComputeDelete
	}
	transport := &googleSingleDispatchHTTP{base: r.base, method: http.MethodPost, host: "compute.googleapis.com", path: "/compute/v1/projects/" + project + "/global/firewalls"}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	hc, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return nil, errGoogleComputeDelete
	}
	hc.Timeout = 20 * time.Second
	hc.CheckRedirect = noGoogleIdentityRedirect
	api, err := compute.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://compute.googleapis.com/compute/v1/"), option.WithLogger(logger))
	if err != nil {
		return nil, errGoogleComputeDelete
	}
	if _, err = api.Firewalls.Insert(project, &firewall).RequestId(requestID).Context(ctx).Do(); err != nil || len(transport.raw) == 0 {
		if err == nil {
			err = errGoogleComputeDelete
		}
		return providerWriteFailure(ctx, err, schema), errGoogleComputeDelete
	}
	return bytes.Clone(transport.raw), nil
}
