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
// in the project. An unknown answer is a refusal.
func (c *ReadClient) CheckRecoveryCopyAccess(ctx context.Context, account, project string) error {
	if c == nil || c.clock == nil {
		return errRecoveryCopyAccess
	}
	request := ProjectIAMRequest{Account: account, Project: project, Permission: recoveryCopyPermission}
	observed, err := c.ObserveProjectIAM(ctx, request)
	if err != nil {
		return fmt.Errorf("recovery copy permission check: %w", err)
	}
	if !observed.GrantedFor(request, c.clock().UTC()) {
		return fmt.Errorf("%w; give it roles/storage.objectCreator on project %s until the recovery has finished", errRecoveryCopyAccess, project)
	}
	return nil
}
