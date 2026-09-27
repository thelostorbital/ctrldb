// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
)

type sdkIdentityGuardTarget struct {
	ProjectNumber string `json:"projectNumber"`
	PolicyID      string `json:"policyId"`
}

// Read both resources inside the same authenticated SDK process. The caller
// still brackets its permission checks with two independent fresh snapshots.
func (c *ReadClient) readSDKGuardedIdentity(ctx context.Context, runtime sdkRuntime, common commandContext, guard deploymentDeletionGuardRequest) (commandContext, []byte, error) {
	fail := func() (commandContext, []byte, error) { return commandContext{}, nil, errBackupDeny }
	if c == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || common.account != guard.Account || common.project != guard.Project {
		return fail()
	}
	target := sdkIdentitySnapshotTarget{Account: common.account, Project: common.project, Guard: &sdkIdentityGuardTarget{ProjectNumber: guard.ProjectNumber, PolicyID: guard.PolicyID}}
	raw, err := c.boundary.runSDKIdentitySnapshot(ctx, c.identitySnapshotRequest(), runtime, target)
	if err != nil || ctx.Err() != nil || raw.Stderr.String() != "" {
		return fail()
	}
	var wire struct {
		Identity json.RawMessage `json:"identity"`
		Guard    json.RawMessage `json:"guard"`
	}
	if decodeProviderJSON(raw.Stdout, &wire, false) != nil {
		return fail()
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw.Stdout, &fields) != nil || len(fields) != 2 || fields["identity"] == nil || fields["guard"] == nil {
		return fail()
	}
	identity, _, err := parseSDKIdentitySnapshot(wire.Identity, common)
	if err != nil || identity.projectNumber != guard.ProjectNumber {
		return fail()
	}
	policy, err := parseDeploymentDeletionGuard(wire.Guard, guard, c.clock().UTC())
	if err != nil || ctx.Err() != nil {
		return fail()
	}
	return identity, policy, nil
}
