// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"net/http"

	compute "google.golang.org/api/compute/v1"
)

// changeInstancePowerByID dispatches one stop or start of the original VM,
// selected only by its numeric ID, with the caller's request ID: once, no
// retry. The raw operation feeds the unchanged power readback.
func (r *googleIdentityReader) changeInstancePowerByID(ctx context.Context, target sdkInstancePowerIDTarget) ([]byte, error) {
	if !target.valid() {
		return nil, errGoogleComputeDelete
	}
	path := "/compute/v1/projects/" + target.Project + "/zones/" + target.Zone + "/instances/" + target.InstanceID + "/" + target.Action
	return r.computeDispatch(ctx, googleIdentityTarget{Account: target.Account, Project: target.Project}, http.MethodPost, path, "InstancePowerFailureV1", "all", func(api *compute.Service) error {
		var err error
		if target.Action == "stop" {
			_, err = api.Instances.Stop(target.Project, target.Zone, target.InstanceID).RequestId(target.RequestID).Context(ctx).Do()
		} else {
			_, err = api.Instances.Start(target.Project, target.Zone, target.InstanceID).RequestId(target.RequestID).Context(ctx).Do()
		}
		return err
	})
}

// changeOriginalInstancePowerByID chooses the official client under explicit
// ADC and the legacy program otherwise.
func (c *ReadClient) changeOriginalInstancePowerByID(ctx context.Context, runtime sdkRuntime, target sdkInstancePowerIDTarget) ([]byte, error) {
	if c.googleIdentity != nil {
		raw, err := c.googleIdentity.changeInstancePowerByID(ctx, target)
		if err != nil {
			return raw, errInstancePowerID
		}
		return raw, nil
	}
	return c.boundary.changeOriginalInstancePowerByID(ctx, runtime, target)
}
