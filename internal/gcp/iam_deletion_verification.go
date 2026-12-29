// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"time"
)

const iamDeletionPollInterval = 250 * time.Millisecond

// verifyServiceAccountDeletion tolerates a successful deletion remaining in
// an immediately following inventory. Only successful complete inventories
// establish absence. It never repeats the deletion, and a provider error,
// cancellation, or bounded verification deadline leaves the outcome blocked.
func (client *IAMClient) verifyServiceAccountDeletion(ctx context.Context, command commandContext, uniqueID string) error {
	verification, cancel := context.WithTimeout(ctx, client.commandTimeout)
	defer cancel()
	for {
		if verification.Err() != nil {
			return iamError(IAMFailureVerification, "service-account deletion observation expired")
		}
		accounts, err := client.listServiceAccounts(verification, command)
		if err != nil {
			return err
		}
		if verification.Err() != nil {
			return iamError(IAMFailureVerification, "service-account deletion observation expired")
		}
		present := false
		for _, observedID := range accounts {
			if observedID == uniqueID {
				present = true
				break
			}
		}
		if !present {
			return nil
		}
		timer := time.NewTimer(iamDeletionPollInterval)
		select {
		case <-verification.Done():
			timer.Stop()
			return iamError(IAMFailureVerification, "service-account deletion observation expired")
		case <-timer.C:
		}
	}
}
