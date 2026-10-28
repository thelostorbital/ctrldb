// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

// Retain the raw Role document for CompareRunRole: its canonical hash and
// reviewed etag are domain evidence, not the client's default JSON encoding.
func (c *ReadClient) googleBackupRunRole(ctx context.Context, common commandContext, roleID string) ([]byte, error) {
	target := googleInheritedRoleTarget{
		Identity: googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber},
		Name:     IAMCustomRoleName(common.project, roleID),
	}
	if ctx == nil || ctx.Err() != nil || !iamRoleIDPattern.MatchString(roleID) || !target.valid() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errBackupDeny
	}
	// Same stable role lifetime and invalidation as the original roles describe.
	result, err := c.reusedRead(ctx, "google-backup-run-role", target, []string{"iam", "escrow"}, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.inheritedRole(bounded, target)
		return runner.Result{Stdout: raw}, err
	})
	if err != nil {
		return nil, errBackupDeny
	}
	return result.Stdout, nil
}
