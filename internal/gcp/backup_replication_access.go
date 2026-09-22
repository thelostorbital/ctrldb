// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
)

type backupReplicationProbe struct {
	Principal, Permission, Resource string
	Expected                        backupAccessExpectation
}

// Use documented full resource names and let the provider resolve condition
// attributes. Fabricated resource-name/type context could incorrectly satisfy
// a conditional grant. Unknown or incomplete evaluations fail closed.
func backupReplicationProbes(r BackupConfigurationRequest, operator string, runEnabled bool) ([]backupReplicationProbe, error) {
	if validateBackupConfiguration(r) != nil || !accountPattern.MatchString(operator) {
		return nil, errBackupDeny
	}
	project := "//cloudresourcemanager.googleapis.com/projects/" + r.Home.Configuration.Project()
	identity := "//iam.googleapis.com/" + r.DR.Writer.Name
	run := backupAccessNoGrant
	if runEnabled {
		run = backupAccessGranted
	}
	result := []backupReplicationProbe{
		{r.DR.Writer.Email, "storagetransfer.jobs.run", project, run},
		{r.Home.Writer.Email, "storagetransfer.jobs.run", project, backupAccessNoGrant},
		{"project-" + r.Home.ProjectNumber + "@storage-transfer-service.iam.gserviceaccount.com", "iam.serviceAccounts.getAccessToken", identity, backupAccessGranted},
		{"service-" + r.Home.ProjectNumber + "@gcp-sa-cloudscheduler.iam.gserviceaccount.com", "iam.serviceAccounts.getAccessToken", identity, backupAccessGranted},
		{operator, "iam.serviceAccounts.actAs", identity, backupAccessGranted},
	}
	for _, permission := range []string{"storagetransfer.jobs.create", "storagetransfer.jobs.update", "storagetransfer.jobs.delete"} {
		result = append(result, backupReplicationProbe{r.DR.Writer.Email, permission, project, backupAccessNoGrant})
	}
	return result, nil
}

func (client *ReadClient) readBackupReplicationAccess(ctx context.Context, common commandContext, r BackupConfigurationRequest, expected backupReplicationExpectation) (string, error) {
	probes, err := backupReplicationProbes(r, expected.operator, expected.runGrant)
	if err != nil {
		return "", err
	}
	type row struct {
		Probe    backupReplicationProbe
		Decision backupAccessDecision
	}
	rows := make([]row, 0, len(probes))
	for _, probe := range probes {
		raw, err := client.run(ctx, "BackupReplicationAccess", globalArguments(common, "policy-intelligence", "troubleshoot-policy", "iam", probe.Resource, "--principal-email="+probe.Principal, "--permission="+probe.Permission, iamTroubleshootFields))
		if err != nil {
			return "", errBackupDeny
		}
		decision, err := parseLegacyBackupAccessDecision(raw, probe.Expected)
		if err != nil {
			return "", err
		}
		rows = append(rows, row{probe, decision})
	}
	data, err := json.Marshal(rows)
	if err != nil {
		return "", errBackupDeny
	}
	return backupHash(data), nil
}
