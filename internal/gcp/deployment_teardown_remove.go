// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"

	"github.com/thelostorbital/ctrldb/internal/control"
)

// Select the transport before dispatch: a configured Google identity sends
// every kind through its official Go client. Only the explicit unconfigured
// mode still runs the SDK program. Failures never fall back.
func (c *ReadClient) deleteTeardownResource(ctx context.Context, runtime sdkRuntime, target teardownTarget) ([]byte, error) {
	if c == nil || ctx == nil || ctx.Err() != nil || !runtime.matches(c.boundary) || !target.validDelete() {
		return nil, errTeardown
	}
	if _, compute := teardownComputeScope[target.Kind]; compute && c.googleIdentity != nil {
		return c.deleteTeardownCompute(ctx, runtime, target)
	}
	if _, resource := googleTeardownResourceEndpoints[target.Kind]; resource && c.googleIdentity != nil {
		return c.deleteTeardownGoogleResource(ctx, runtime, target)
	}
	if c.googleIdentity != nil {
		return nil, errTeardown
	}
	return c.boundary.deleteTeardownResource(ctx, runtime, target)
}

// Both approved workflows retain their original admission, intent and result
// records. The callbacks bind the existing ownership observer and durable journal.
func (c *ReadClient) teardownRemover(ctx context.Context, runtime sdkRuntime, approval control.DeploymentApproval, observe func(context.Context) (control.OwnershipEvidence, error), write func(string, any) error, schema string) func(string, teardownTarget) ([]byte, error) {
	return func(step string, target teardownTarget) ([]byte, error) {
		if c == nil || c.clock == nil || observe == nil || write == nil || (schema != "DeploymentTeardownIntentV1" && schema != "RestoreCleanupIntentV1") || !approval.ValidAt(c.clock().UTC()) || !target.validDelete() {
			return nil, errTeardown
		}
		ownership, err := observe(ctx)
		if err != nil {
			return nil, errTeardown
		}
		if write(step+"-intent", struct {
			Schema    string
			Target    teardownTarget
			Ownership json.RawMessage
		}{schema, target, ownership.JSON()}) != nil {
			return nil, errTeardown
		}
		raw, err := c.deleteTeardownResource(ctx, runtime, target)
		if recordErr := write(step+"-result", struct {
			Response  json.RawMessage
			Succeeded bool
		}{json.RawMessage(validJSONOrNull(raw)), err == nil}); recordErr != nil || err != nil {
			return nil, errTeardown
		}
		return raw, nil
	}
}
