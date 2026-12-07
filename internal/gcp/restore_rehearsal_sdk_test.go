// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// A completed apply through the composite, then the public restore review and
// the approved rehearsal on an isolated target: creation, host preparation,
// both verified restores, deletion of every temporary resource and the lock
// release. Each stage reached is logged, so a refusal names where it stopped.
func TestRestoreRehearsalAfterCompletedApplyThroughSDK(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactoryWithApply(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-volume-enroll"}, func(t *testing.T, f deploymentApplySDKFixture) {
		result, _, err := runPublicApplyHostFixture(t, f, applyActivatedPeer(f.State.SDK), func() { seedApplyEscrowReadiness(t, f); seedApplyCompletion(t, f) })
		if err != nil || result.Completion == nil {
			t.Fatal("completed apply", err)
		}
		ctx := context.Background()
		c := f.Client
		// The host's backups in the home bucket, in front of the composite.
		source, err := readRestoreSource(f.Options.Directory, result.Completion.OperationID)
		if err != nil {
			t.Fatal("restore source", err)
		}
		backups := &restoreReviewProvider{next: c.googleIdentity.base, bucket: source.source.Bucket, prefix: source.source.Prefix + "/", content: map[string][]byte{}}
		addRestoreReviewBackups(backups, source.source.Prefix, c.clock().UTC())
		c.googleIdentity.base = backups
		operation := "op-" + strings.Repeat("7", 16)
		encoded, summary, err := c.ReviewRestoreRehearsal(ctx, RestoreReviewOptions{Directory: f.Options.Directory, ApplyOperationID: result.Completion.OperationID, OperationID: operation})
		if err != nil {
			t.Fatal("restore review", err)
		}
		review, err := provision.ParseRestoreReview(encoded)
		if err != nil {
			t.Fatal("restore review", err)
		}
		approval, err := control.PrepareRestoreApproval(encoded, operation, review.Account, summary.ReviewSHA256, review.Environment, c.clock().UTC())
		if err != nil {
			t.Fatal("restore approval", err)
		}
		started := time.Now()
		rehearsal, err := c.RehearseRestore(ctx, RestoreRehearsalOptions{
			Approval: approval, Directory: f.Options.Directory, Holder: f.Options.Holder, Version: f.Options.Version,
			Executable: f.Options.Executable, Archive: f.Options.Archive, Key: f.Options.Key, Runtime: f.Options.Runtime,
			Progress: func(stage string) { t.Log("restore stage:", stage, time.Since(started).Round(time.Second)) },
		})
		for _, r := range rehearsal.Restores {
			t.Log("restored", r.Kind, r.Backup.Name, r.Canaries.Count, r.RecoverySecs)
		}
		for _, o := range rehearsal.Cleanup {
			t.Log("cleanup", o.State, o.Kind, o.Name)
		}
		if err != nil || !rehearsal.Released || len(rehearsal.Restores) != 2 {
			t.Fatal("restore rehearsal", err, "released:", rehearsal.Released, "restores:", len(rehearsal.Restores))
		}
	})
}
