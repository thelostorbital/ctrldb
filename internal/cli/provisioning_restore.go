// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"path/filepath"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/gcp"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// provisioningRestoreReview writes the canonical review of one isolated
// restore rehearsal of a completed deployment: the newest CtrlDB backup, the
// copy bounds, the derived target and its priced cost. It reads records and
// the provider only and authorizes nothing until its digest is typed back.
func (run *invocation) provisioningRestoreReview(args []string) int {
	set := newFlagSet("provision restore-review", run.stderr)
	stateDir := set.String("state-dir", "", "the completed apply's private state directory")
	apply := set.String("apply-operation", "", "operation ID of the completed apply")
	gcloud := set.String("gcloud", "", "absolute path of the reviewed gcloud executable")
	output := set.String("output", "", "absolute path for the new review file (created exclusively)")
	if err := set.Parse(args); err != nil || set.NArg() != 0 || *stateDir == "" || *apply == "" || *gcloud == "" || *output == "" || !filepath.IsAbs(*output) {
		run.errorf("restore-review requires --state-dir, --apply-operation, --gcloud and an absolute --output")
		return ExitUsage
	}
	directory, err := control.NewStateDirectory(*stateDir)
	if err != nil {
		run.errorf("state directory rejected: %v", err)
		return ExitPreconditionFailed
	}
	client, err := run.readClient(*gcloud)
	if err != nil {
		run.errorf("%v", err)
		return ExitPreconditionFailed
	}
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return ExitPreconditionFailed
	}
	operation := "op-" + hex.EncodeToString(raw[:])
	encoded, summary, err := client.ReviewRestoreRehearsal(run.environment.Context, gcp.RestoreReviewOptions{Directory: directory, ApplyOperationID: *apply, OperationID: operation})
	if err != nil {
		run.errorf("restore review refused: %v", err)
		return ExitPreconditionFailed
	}
	review, err := provision.ParseRestoreReview(encoded)
	if err != nil {
		run.errorf("restore review invalid: %v", err)
		return ExitPreconditionFailed
	}
	digest, err := review.SHA256()
	if err != nil || writeExclusive(*output, encoded) != nil {
		run.errorf("restore review not written; %s must not already exist", *output)
		return ExitPreconditionFailed
	}
	run.outputf("Restore rehearsal review for environment %s in project %s (apply %s).", review.Environment, review.Project, review.ApplyOperationID)
	run.outputf("  base backup:   %s (last write %d)", summary.Backup.Name, summary.Backup.LastWriteSeconds)
	run.outputf("  copy:          %d objects, %d bytes into %s (emptied afterwards; the bucket is kept because the project guard denies bucket deletion)", summary.CopyObjects, summary.CopyBytes, summary.Bucket)
	run.outputf("  target VM:     %s in the restore subnet, no external address (deleted afterwards)", summary.Instance)
	run.outputf("  cleanup:       disable deletion protection on the temporary VM, then delete it and its recorded resources")
	run.outputf("  restores:      the base backup, then a point in time one minute before the newest copied oplog")
	run.outputf("  cost ceiling:  USD %s for at most %s", formatMicros(summary.Subtotal), provision.RestoreReviewValidity)
	run.outputf("Review valid until %s. SHA-256 %s", review.ValidUntil.Format("2006-01-02T15:04:05Z"), digest)
	run.outputf("To run the rehearsal, run:")
	run.outputf("  ctrldb provision restore --review %s --state-dir %s --gcloud %s --host-runtime <dir> <host release flags> --confirm-review %s --confirm-environment %s --confirm-operation %s", *output, *stateDir, *gcloud, digest, review.Environment, review.OperationID)
	return ExitOK
}

func formatMicros(micros int64) string {
	return fmt.Sprintf("%d.%06d", micros/1_000_000, micros%1_000_000)
}

// provisioningRestore runs one reviewed restore rehearsal. It is a live
// mutation: it is refused unless the build enables live apply, and requires
// the review digest, environment and operation typed back.
func (run *invocation) provisioningRestore(args []string) int {
	if liveApply != "enabled" {
		run.errorf("%s", LiveApplyRefusal)
		return ExitApprovalRequired
	}
	set := newFlagSet("provision restore", run.stderr)
	reviewPath := set.String("review", "", "the restore review file")
	stateDir := set.String("state-dir", "", "the completed apply's private state directory")
	gcloud := set.String("gcloud", "", "absolute path of the reviewed gcloud executable")
	runtimeDir := set.String("host-runtime", "", "reviewed local host runtime tree matching the compiled catalog")
	confirmReview := set.String("confirm-review", "", "full SHA-256 of the review, typed to confirm")
	confirmEnvironment := set.String("confirm-environment", "", "environment name, typed to confirm")
	confirmOperation := set.String("confirm-operation", "", "restore operation ID from the review")
	var executorFlags hostExecutorFlags
	executorFlags.register(set)
	if err := set.Parse(args); err != nil || set.NArg() != 0 || *reviewPath == "" || *stateDir == "" || *gcloud == "" || *runtimeDir == "" || *confirmReview == "" || *confirmEnvironment == "" || *confirmOperation == "" || executorFlags.bootstrap == "" {
		run.errorf("restore requires --review, --state-dir, --gcloud, --host-runtime, the five host release flags, --confirm-review, --confirm-environment and --confirm-operation")
		return ExitUsage
	}
	raw, err := readTeardownReviewFile(*reviewPath)
	if err != nil {
		run.errorf("restore review unreadable: %v", err)
		return ExitPreconditionFailed
	}
	review, err := provision.ParseRestoreReview(raw)
	if err != nil {
		run.errorf("restore review rejected: %v", err)
		return ExitPreconditionFailed
	}
	approval, err := control.PrepareRestoreApproval(raw, *confirmOperation, review.Account, *confirmReview, *confirmEnvironment, run.environment.Now().UTC())
	if err != nil {
		run.errorf("typed confirmation does not match a current review: %v", err)
		return ExitApprovalRequired
	}
	ctx := run.environment.Context
	directory, err := control.NewStateDirectory(*stateDir)
	if err != nil {
		run.errorf("state directory rejected: %v", err)
		return ExitPreconditionFailed
	}
	if hostReview, err := executorFlags.review(ctx); err != nil || hostReview == nil {
		run.errorf("host release rejected: %v", err)
		return ExitPreconditionFailed
	}
	executable, archive, key, err := executorFlags.read()
	if err != nil {
		run.errorf("host release unreadable: %v", err)
		return ExitPreconditionFailed
	}
	payload, err := hostruntime.ReviewPayload(ctx, *runtimeDir)
	if err != nil {
		run.errorf("host runtime tree rejected: %v", err)
		return ExitPreconditionFailed
	}
	client, err := run.readClient(*gcloud)
	if err != nil {
		run.errorf("%v", err)
		return ExitPreconditionFailed
	}
	holder, err := run.operatorHolder(review.Account)
	if err != nil {
		run.errorf("operator session identity unavailable: %v", err)
		return ExitPreconditionFailed
	}
	run.outputf("Rehearsing restore of environment %s (operation %s) on an isolated target; every resource it creates is deleted afterwards except the copy bucket, which is emptied and kept.", review.Environment, review.OperationID)
	result, err := client.RehearseRestore(ctx, gcp.RestoreRehearsalOptions{
		Approval: approval, Directory: directory, Holder: holder, Version: Version,
		Executable: executable, Archive: archive, Key: key, Runtime: payload,
		Progress: func(stage string) { run.outputf("stage: %s", stage) },
	})
	for _, r := range result.Restores {
		run.outputf("restored %s: backup %s, %d canaries, newest %s, %d s to recover", r.Kind, r.Backup.Name, r.Canaries.Count, r.Canaries.Newest, r.RecoverySecs)
	}
	for _, o := range result.Cleanup {
		run.outputf("%s: %s %s", o.State, o.Kind, o.Name)
	}
	if err != nil {
		run.errorf("%v", err)
		if result.Released {
			run.errorf("the target was deleted and the environment lock released; records are in %s", *stateDir)
			return ExitPartial
		}
		run.errorf("records are in %s; follow the incident procedure before any new operation", *stateDir)
		return ExitPartial
	}
	run.outputf("Restore rehearsal verified; the target was deleted and the environment lock released.")
	return ExitOK
}
