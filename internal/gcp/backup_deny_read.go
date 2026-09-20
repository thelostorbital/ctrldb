// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import "context"

// ObserveBackupDeny reads the exact policy through the pinned SDK, checks its
// original UID and template, and brackets it with keyless writer-incarnation
// and direct tag-binding checks. This is only one part of protection discovery: bucket
// settings, allow policies and effective/live permission proofs are separate.
func (client *ReadClient) ObserveBackupDeny(ctx context.Context, account string, request BackupDenyRequest, expectedUID string) (BackupDenyObservation, error) {
	if client == nil || client.boundary == nil || client.clock == nil || client.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !accountPattern.MatchString(account) || !backupUID.MatchString(expectedUID) {
		return BackupDenyObservation{}, errBackupDeny
	}
	policy, err := RenderBackupDenyPolicy(request)
	if err != nil {
		return BackupDenyObservation{}, errBackupDeny
	}
	started := client.clock().UTC()
	if started.IsZero() {
		return BackupDenyObservation{}, errBackupDeny
	}
	ctx, cancel := context.WithTimeout(ctx, client.evidenceTTL)
	defer cancel()
	c := request.Configuration
	common, _, err := client.readIdentity(ctx, commandContext{account: account, project: c.Project(), region: c.Region(), zone: c.Zone()})
	if err != nil || common.projectNumber != request.ProjectNumber {
		return BackupDenyObservation{}, errBackupDeny
	}
	checkWriter := func() error {
		command := iamServiceAccountDescribeArguments(common, request.Writer.Email)
		raw, err := client.run(ctx, command.schema, command.arguments)
		if err != nil {
			return errBackupDeny
		}
		got, err := iamParseServiceAccount(raw, common.project, request.Writer.Email)
		if err != nil || got != request.Writer || got.Disabled {
			return errBackupDeny
		}
		command = iamServiceAccountKeysArguments(common, request.Writer.Email)
		raw, err = client.run(ctx, command.schema, command.arguments)
		if err != nil {
			return errBackupDeny
		}
		count, err := iamParseUserManagedKeyCount(raw)
		if err != nil || count != 0 {
			return errBackupDeny
		}
		return nil
	}
	if checkWriter() != nil {
		return BackupDenyObservation{}, errBackupDeny
	}
	tags, err := client.observeBackupTags(ctx, common, request)
	if err != nil {
		return BackupDenyObservation{}, errBackupDeny
	}
	args := globalArguments(common, "iam", "policies", "get", request.PolicyID, "--attachment-point=cloudresourcemanager.googleapis.com/projects/"+common.projectNumber, "--kind=denypolicies", "--format=json")
	raw, err := client.run(ctx, "IAMBackupDenyPolicyV2", args)
	if err != nil {
		return BackupDenyObservation{}, errBackupDeny
	}
	result, err := policy.Compare(raw, expectedUID, client.clock().UTC())
	if err != nil || checkWriter() != nil {
		return BackupDenyObservation{}, errBackupDeny
	}
	afterTags, err := client.observeBackupTags(ctx, common, request)
	if err != nil || afterTags != tags {
		return BackupDenyObservation{}, errBackupDeny
	}
	result.Tags = tags
	finished := client.clock().UTC()
	if ctx.Err() != nil || finished.Before(started) || !finished.Before(started.Add(client.evidenceTTL)) {
		return BackupDenyObservation{}, errBackupDeny
	}
	// Age evidence from the beginning of the bracket, not the final query.
	result.ObservedAt = started
	return result, nil
}
