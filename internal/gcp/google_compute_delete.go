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
	"reflect"
	"strings"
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
	return r.computeDispatch(ctx, identity, http.MethodDelete, path, schema, "all", call)
}

// computeDispatch runs one Compute write through singleDispatchWrite.
func (r *googleIdentityReader) computeDispatch(ctx context.Context, identity googleIdentityTarget, method, path, schema, mutation string, call func(*compute.Service) error) ([]byte, error) {
	return r.singleDispatchWrite(ctx, identity, method, "compute.googleapis.com", path, schema, mutation, func(hc *http.Client, logger *slog.Logger) error {
		api, err := compute.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://compute.googleapis.com/compute/v1/"), option.WithLogger(logger))
		if err != nil {
			return err
		}
		return call(api)
	})
}

// singleDispatchWrite confirms the selected identity, then gives call an HTTP
// client whose only transport admits exactly one method/host/path request (no
// retry, no redirect, 20-second timeout). It returns the raw 200 response, or
// the closed failure diagnostic for schema when the outcome is unknown.
func (r *googleIdentityReader) singleDispatchWrite(ctx context.Context, identity googleIdentityTarget, method, host, path, schema, mutation string, call func(*http.Client, *slog.Logger) error) ([]byte, error) {
	return r.singleDispatchGuarded(ctx, identity, &googleSingleDispatchHTTP{base: r.base, method: method, host: host, path: path, mutation: mutation}, schema, call)
}

// singleDispatchGuarded is singleDispatchWrite with a caller-built guard (for
// paths compared unescaped, such as object names).
func (r *googleIdentityReader) singleDispatchGuarded(ctx context.Context, identity googleIdentityTarget, transport *googleSingleDispatchHTTP, schema string, call func(*http.Client, *slog.Logger) error) ([]byte, error) {
	creds, err := r.identityCredentials(ctx, identity)
	if err != nil {
		return nil, errGoogleComputeDelete
	}
	defer r.closeIdle()
	if _, err = r.readWithCredentials(ctx, identity, creds); err != nil {
		return providerWriteFailure(ctx, errGoogleDeploymentObjectCredentials, schema), errGoogleComputeDelete
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	hc, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{identity.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return nil, errGoogleComputeDelete
	}
	hc.Timeout = 20 * time.Second
	hc.CheckRedirect = noGoogleIdentityRedirect
	if err = call(hc, logger); err != nil || len(transport.raw) == 0 {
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
	if decodeReviewedBody(body, &firewall) != nil {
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
	transport := &googleSingleDispatchHTTP{base: r.base, method: http.MethodPost, host: "compute.googleapis.com", path: "/compute/v1/projects/" + project + "/global/firewalls", mutation: "firewall"}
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

// forceSendPresent marks every field present in the reviewed body, at every
// nesting level, for explicit sending, so a reviewed false, zero or empty list
// (for example autoCreateSubnetworks=false, a disk's autoDelete=false or a
// NIC's accessConfigs=[]) reaches the API instead of being omitted.
func forceSendPresent(target any, body json.RawMessage) error {
	return forceSendValue(reflect.ValueOf(target).Elem(), body)
}

func forceSendValue(v reflect.Value, body json.RawMessage) error {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return nil
		}
		return forceSendValue(v.Elem(), body)
	case reflect.Slice:
		var items []json.RawMessage
		if err := json.Unmarshal(body, &items); err != nil || len(items) != v.Len() {
			return errGoogleComputeDelete
		}
		for i := range items {
			if err := forceSendValue(v.Index(i), items[i]); err != nil {
				return err
			}
		}
		return nil
	case reflect.Struct:
	default:
		return nil
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(body, &keys); err != nil {
		return errGoogleComputeDelete
	}
	field := v.FieldByName("ForceSendFields")
	if !field.IsValid() {
		return errGoogleComputeDelete
	}
	var names []string
	for i := 0; i < v.NumField(); i++ {
		tag := strings.Split(v.Type().Field(i).Tag.Get("json"), ",")[0]
		raw, ok := keys[tag]
		if !ok || tag == "" || tag == "-" {
			continue
		}
		names = append(names, v.Type().Field(i).Name)
		if err := forceSendValue(v.Field(i), raw); err != nil {
			return err
		}
	}
	field.Set(reflect.ValueOf(names))
	return nil
}

// decodeReviewedBody decodes a closed reviewed body strictly (unknown fields
// refused) and forces every present field to be sent.
func decodeReviewedBody(body json.RawMessage, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil || decoder.More() {
		return errGoogleComputeDelete
	}
	return forceSendPresent(target, body)
}

// insertNetwork dispatches the reviewed network insert once (request ID, no
// retry); the raw operation feeds the unchanged verification.
func (r *googleIdentityReader) insertNetwork(ctx context.Context, target sdkNetworkInsertTarget) ([]byte, error) {
	var network compute.Network
	if !target.valid() || decodeReviewedBody(target.Body, &network) != nil {
		return nil, errGoogleComputeDelete
	}
	return r.computeInsert(ctx, googleIdentityTarget{Account: target.Account, Project: target.Project},
		"/compute/v1/projects/"+target.Project+"/global/networks", "NetworkInsertFailureV1", "network",
		func(api *compute.Service) error {
			_, err := api.Networks.Insert(target.Project, &network).RequestId(target.RequestID).Context(ctx).Do()
			return err
		})
}

// computeInsert dispatches one Compute insert through a single-dispatch POST
// transport and returns the raw operation or a closed failure diagnostic.
func (r *googleIdentityReader) computeInsert(ctx context.Context, identity googleIdentityTarget, path, schema, mutation string, call func(*compute.Service) error) ([]byte, error) {
	return r.computeDispatch(ctx, identity, http.MethodPost, path, schema, mutation, call)
}

// insertSubnet dispatches the reviewed subnet insert once, attached to its
// parent network by numeric ID as the legacy program did.
func (r *googleIdentityReader) insertSubnet(ctx context.Context, target sdkSubnetInsertTarget) ([]byte, error) {
	var subnet compute.Subnetwork
	if !target.valid() || decodeReviewedBody(target.Body, &subnet) != nil {
		return nil, errGoogleComputeDelete
	}
	subnet.Network = "projects/" + target.Project + "/global/networks/" + target.NetworkID
	return r.computeInsert(ctx, googleIdentityTarget{Account: target.Account, Project: target.Project},
		"/compute/v1/projects/"+target.Project+"/regions/"+target.Region+"/subnetworks", "SubnetInsertFailureV1", "network",
		func(api *compute.Service) error {
			_, err := api.Subnetworks.Insert(target.Project, target.Region, &subnet).RequestId(target.RequestID).Context(ctx).Do()
			return err
		})
}

// insertRouter dispatches the reviewed router insert once, attached to its
// network and NAT subnets by numeric ID as the legacy program did.
func (r *googleIdentityReader) insertRouter(ctx context.Context, target sdkRouterInsertTarget) ([]byte, error) {
	var router compute.Router
	if !target.valid() || decodeReviewedBody(target.Body, &router) != nil || len(router.Nats) != 1 || len(router.Nats[0].Subnetworks) != len(target.SubnetIDs) {
		return nil, errGoogleComputeDelete
	}
	router.Network = "projects/" + target.Project + "/global/networks/" + target.NetworkID
	for i, subnet := range router.Nats[0].Subnetworks {
		subnet.Name = "projects/" + target.Project + "/regions/" + target.Region + "/subnetworks/" + target.SubnetIDs[i]
	}
	return r.computeInsert(ctx, googleIdentityTarget{Account: target.Account, Project: target.Project},
		"/compute/v1/projects/"+target.Project+"/regions/"+target.Region+"/routers", "RouterInsertFailureV1", "router",
		func(api *compute.Service) error {
			_, err := api.Routers.Insert(target.Project, target.Region, &router).RequestId(target.RequestID).Context(ctx).Do()
			return err
		})
}

// insertAddress dispatches the reviewed internal address insert once,
// attached to its subnet by numeric ID as the legacy program did.
func (r *googleIdentityReader) insertAddress(ctx context.Context, target sdkAddressInsertTarget) ([]byte, error) {
	var address compute.Address
	if !target.valid() || decodeReviewedBody(target.Body, &address) != nil {
		return nil, errGoogleComputeDelete
	}
	address.Subnetwork = "projects/" + target.Project + "/regions/" + target.Region + "/subnetworks/" + target.SubnetID
	return r.computeInsert(ctx, googleIdentityTarget{Account: target.Account, Project: target.Project},
		"/compute/v1/projects/"+target.Project+"/regions/"+target.Region+"/addresses", "AddressInsertFailureV1", "address",
		func(api *compute.Service) error {
			_, err := api.Addresses.Insert(target.Project, target.Region, &address).RequestId(target.RequestID).Context(ctx).Do()
			return err
		})
}

// insertDisk dispatches the reviewed disk insert once (request ID, no retry).
func (r *googleIdentityReader) insertDisk(ctx context.Context, target sdkDiskInsertTarget) ([]byte, error) {
	var disk compute.Disk
	if !target.valid() || decodeReviewedBody(target.Body, &disk) != nil {
		return nil, errGoogleComputeDelete
	}
	return r.computeInsert(ctx, googleIdentityTarget{Account: target.Account, Project: target.Project},
		"/compute/v1/projects/"+target.Project+"/zones/"+target.Zone+"/disks", "DiskInsertFailureV1", "disk",
		func(api *compute.Service) error {
			_, err := api.Disks.Insert(target.Project, target.Zone, &disk).RequestId(target.RequestID).Context(ctx).Do()
			return err
		})
}

// insertInstance dispatches the reviewed VM insert once (request ID, no
// retry). When the caller supplies numeric incarnations, the disks, network
// and subnet are attached by numeric ID exactly as the legacy program did.
func (r *googleIdentityReader) insertInstance(ctx context.Context, target sdkInstanceInsertTarget) ([]byte, error) {
	var instance compute.Instance
	if !target.valid() || decodeReviewedBody(target.Body, &instance) != nil || len(instance.Disks) != 2 || len(instance.NetworkInterfaces) != 1 {
		return nil, errGoogleComputeDelete
	}
	if target.NetworkID != "" {
		base := "projects/" + target.Project
		zone := base + "/zones/" + target.Zone
		region := base + "/regions/" + target.Zone[:strings.LastIndexByte(target.Zone, '-')]
		instance.Disks[0].Source = zone + "/disks/" + target.BootDiskID
		instance.Disks[1].Source = zone + "/disks/" + target.DataDiskID
		instance.NetworkInterfaces[0].Network = base + "/global/networks/" + target.NetworkID
		instance.NetworkInterfaces[0].Subnetwork = region + "/subnetworks/" + target.SubnetID
	}
	return r.computeInsert(ctx, googleIdentityTarget{Account: target.Account, Project: target.Project},
		"/compute/v1/projects/"+target.Project+"/zones/"+target.Zone+"/instances", "InstanceInsertFailureV1", "instance",
		func(api *compute.Service) error {
			_, err := api.Instances.Insert(target.Project, target.Zone, &instance).RequestId(target.RequestID).Context(ctx).Do()
			return err
		})
}
