// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import "context"

// verifyBackupWriterAccount compares metadata with the original receipt before
// the caller reads user-managed keys or admits any further backup evidence.
func (client *ReadClient) verifyBackupWriterAccount(ctx context.Context, common commandContext, expected IAMServiceAccountObservation) error {
	target := googleIAMAccountTarget{Identity: googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}, Email: expected.Email}
	if ctx == nil || ctx.Err() != nil || !target.valid() || client.commandTimeout <= 0 || client.commandTimeout > readTimeout {
		return errBackupDeny
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), client.commandTimeout)
	defer cancel()
	var raw []byte
	var err error
	if client.googleIdentity != nil {
		raw, err = client.googleIdentity.iamAccountDocument(bounded, target)
	} else {
		command := iamServiceAccountDescribeArguments(common, expected.Email)
		raw, err = client.run(bounded, command.schema, command.arguments)
	}
	if err != nil || bounded.Err() != nil {
		return errBackupDeny
	}
	observed, err := iamParseServiceAccount(raw, common.project, expected.Email)
	if err != nil || observed != expected || observed.Disabled {
		return errBackupDeny
	}
	return nil
}
