// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"errors"
	"fmt"
)

// recoveryCopyPermission lets the operator copy the lost environment's backup
// into the new home bucket. CtrlDB gives the operator only read access there,
// and the project owner role does not contain it (live, 2 January 2027: every
// copy was refused, an hour into the deployment).
const recoveryCopyPermission = "storage.objects.create"

var errRecoveryCopyAccess = errors.New("the account may not create storage objects in this project, and a recovery copies the backup with it; nothing was created")

// CheckRecoveryCopyAccess asks Google whether the account may create objects
// in the project. The question carries the resource, as the deployment's own
// permission checks do: without it the Troubleshooter cannot evaluate a grant
// with an expiry date. An unknown answer is a refusal.
func (c *ReadClient) CheckRecoveryCopyAccess(ctx context.Context, account, project string) error {
	if c == nil || ctx == nil || ctx.Err() != nil {
		return errRecoveryCopyAccess
	}
	common, err := c.readIdentity(ctx, commandContext{account: account, project: project})
	if err != nil {
		return fmt.Errorf("recovery copy permission check: %w", err)
	}
	reader, err := c.prepareBackupAccessReader(ctx, common)
	if err != nil {
		return fmt.Errorf("recovery copy permission check: %w", err)
	}
	wire, err := reader.readDecisionWire(ctx, backupAccessProbe{Expectation: backupAccessGranted, Probe: IAMProbe{
		StepID: "recovery-copy", Principal: account, Permission: recoveryCopyPermission,
		FullResourceName: "//cloudresourcemanager.googleapis.com/projects/" + project, ResourceName: "projects/" + project,
		ResourceType: "cloudresourcemanager.googleapis.com/Project", ResourceService: "cloudresourcemanager.googleapis.com",
	}})
	if err != nil {
		return fmt.Errorf("recovery copy permission check: %w", err)
	}
	if !backupAccessMatches(wire.Decision, backupAccessGranted) {
		return fmt.Errorf("%w; give it roles/storage.objectCreator on project %s until the recovery has finished", errRecoveryCopyAccess, project)
	}
	return nil
}
