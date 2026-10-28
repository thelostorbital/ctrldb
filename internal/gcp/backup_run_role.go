// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"time"
)

// BackupRunRoleObservation attests the exact role definition and etag, not its
// IAM binding or effective permissions. An etag is not an immutable resource ID.
type BackupRunRoleObservation struct {
	Name, Etag, BindingSHA256, SHA256 string
	ObservedAt                        time.Time
}

// CompareRunRole requires the reviewed role etag. Unknown state, broadened
// permissions, disabled/deleted roles or a different project fail closed.
func (p BackupTransferPlan) CompareRunRole(raw []byte, roleID, etag string, now time.Time) (BackupRunRoleObservation, error) {
	if p.binding == "" || !iamRoleIDPattern.MatchString(roleID) || !iamEtagPattern.MatchString(etag) || now.IsZero() {
		return BackupRunRoleObservation{}, errBackupDeny
	}
	var job backupTransferBody
	var desired iamRoleWire
	if json.Unmarshal(p.job, &job) != nil || json.Unmarshal(p.runRole, &desired) != nil || !backupAuditExactJSON(raw, "name title description includedPermissions stage etag deleted") {
		return BackupRunRoleObservation{}, errBackupDeny
	}
	observed, err := iamParseRole(raw, job.Project, roleID)
	if err != nil || observed.Etag != etag || !iamRoleMatches(observed, IAMRoleDefinition{ID: roleID, Title: desired.Title, Description: desired.Description, Stage: desired.Stage, Permissions: desired.IncludedPermissions}) {
		return BackupRunRoleObservation{}, errBackupDeny
	}
	canonical, err := json.Marshal(observed)
	if err != nil {
		return BackupRunRoleObservation{}, errBackupDeny
	}
	return BackupRunRoleObservation{observed.Name, observed.Etag, p.binding, backupHash(canonical), now.UTC()}, nil
}

func (client *ReadClient) readBackupRunRole(ctx context.Context, common commandContext, plan BackupTransferPlan, roleID, etag string) (BackupRunRoleObservation, error) {
	var raw []byte
	var err error
	if client.googleIdentity != nil {
		raw, err = client.googleBackupRunRole(ctx, common, roleID)
	} else {
		command := iamRoleDescribeArguments(common, roleID)
		raw, err = client.run(ctx, command.schema, command.arguments)
	}
	if err != nil {
		return BackupRunRoleObservation{}, errBackupDeny
	}
	return plan.CompareRunRole(raw, roleID, etag, client.clock().UTC())
}
