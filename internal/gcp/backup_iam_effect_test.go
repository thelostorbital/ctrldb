// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"slices"
	"testing"
)

func TestBackupIAMMutationsInvalidateIAMDecisionChecks(t *testing.T) {
	for kind, want := range map[string]bool{
		"backup-deny": true, "dr-backup-deny": true, "backup-iam": true, "dr-backup-iam": true,
		"backup-tag-binding": true, "dr-backup-tag-binding": true,
		"backup": false, "dr-backup": false, "backup-tag-key": false, "backup-tag-home": false, "backup-tag-dr": false,
	} {
		if backupIAMEffect(kind) != want {
			t.Fatal("IAM effect of protected storage mutation", kind)
		}
	}
	// Every reused check that reads IAM decisions depends on "iam".
	for name, kinds := range map[string][]string{"host access": computeKinds, "storage": storageKinds, "identity": identityKinds, "escrow": escrowKinds} {
		if !slices.Contains(kinds, "iam") {
			t.Fatal(name, "checks are not invalidated by IAM mutations")
		}
	}
	before := mutationVersion(computeKinds)
	noteProviderMutation("iam")
	if mutationVersion(computeKinds) == before {
		t.Fatal("IAM mutation did not invalidate the host access check")
	}
}
