// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"time"
)

// BackupRunGrantObservation attests one reviewed project policy binding. It
// does not prove effective access through inherited policies or other roles.
// Withheld means this role has no binding; it does not prove jobs cannot run.
type BackupRunGrantObservation struct {
	Role, TransferUniqueID, Etag, PolicySHA256 string
	Enabled                                    bool
	ObservedAt                                 time.Time
}

func compareBackupRunGrant(raw []byte, r BackupConfigurationRequest, roleID, etag string, enabled bool, now time.Time) (BackupRunGrantObservation, error) {
	if validateBackupConfiguration(r) != nil || !iamRoleIDPattern.MatchString(roleID) || !iamEtagPattern.MatchString(etag) || now.IsZero() || !backupAuditExactJSON(raw, "bindings role members condition expression title description etag version") {
		return BackupRunGrantObservation{}, errBackupDeny
	}
	policy, err := iamParsePolicy(raw)
	if err != nil || policy.Etag != etag {
		return BackupRunGrantObservation{}, errBackupDeny
	}
	role := IAMCustomRoleName(r.Home.Configuration.Project(), roleID)
	found := false
	for _, binding := range policy.Bindings {
		if binding.Role != role {
			continue
		}
		if !enabled || found || binding.Condition != nil || len(binding.Members) != 1 || binding.Members[0] != "serviceAccount:"+r.DR.Writer.Email {
			return BackupRunGrantObservation{}, errBackupDeny
		}
		found = true
	}
	if found != enabled {
		return BackupRunGrantObservation{}, errBackupDeny
	}
	canonical, err := json.Marshal(policy)
	if err != nil {
		return BackupRunGrantObservation{}, errBackupDeny
	}
	return BackupRunGrantObservation{role, r.DR.Writer.UniqueID, policy.Etag, backupHash(canonical), enabled, now.UTC()}, nil
}

func (client *ReadClient) readBackupRunGrant(ctx context.Context, common commandContext, r BackupConfigurationRequest, expected backupReplicationExpectation) (BackupRunGrantObservation, error) {
	command := iamProjectPolicyGetArguments(common)
	raw, err := client.run(ctx, command.schema, command.arguments)
	if err != nil {
		return BackupRunGrantObservation{}, errBackupDeny
	}
	return compareBackupRunGrant(raw, r, expected.roleID, expected.policyEtag, expected.runGrant, client.clock().UTC())
}
