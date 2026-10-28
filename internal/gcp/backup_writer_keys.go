// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import "context"

// verifyBackupWriterKeys reads only user-managed key metadata after the caller
// verifies the original account. Unknown state or any user-managed key rejects.
func (client *ReadClient) verifyBackupWriterKeys(ctx context.Context, common commandContext, email string) error {
	target := googleIAMAccountTarget{Identity: googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}, Email: email}
	if ctx == nil || ctx.Err() != nil || !target.valid() || client.commandTimeout <= 0 || client.commandTimeout > readTimeout {
		return errBackupDeny
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), client.commandTimeout)
	defer cancel()
	var raw []byte
	var err error
	if client.googleIdentity != nil {
		raw, err = client.googleIdentity.iamAccountKeysDocument(bounded, target)
	} else {
		command := iamServiceAccountKeysArguments(common, email)
		raw, err = client.run(bounded, command.schema, command.arguments)
	}
	if err != nil || bounded.Err() != nil {
		return errBackupDeny
	}
	count, err := iamParseUserManagedKeyCount(raw)
	if err != nil || count != 0 {
		return errBackupDeny
	}
	return nil
}
