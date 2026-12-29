// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/rand"
	"encoding/hex"
	"path/filepath"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/gcp"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// provisioningCloseFailedReview writes the canonical close review of one
// failed disposable apply from its records. It contacts no provider, changes
// nothing and authorizes nothing until it is typed back.
func (run *invocation) provisioningCloseFailedReview(args []string) int {
	set := newFlagSet("provision close-failed-review", run.stderr)
	stateDir := set.String("state-dir", "", "the failed apply's private state directory")
	apply := set.String("apply-operation", "", "operation ID of the failed disposable apply")
	gcloud := set.String("gcloud", "", "absolute path of the reviewed gcloud executable")
	output := set.String("output", "", "absolute path for the new review file (created exclusively)")
	if err := set.Parse(args); err != nil || set.NArg() != 0 || *stateDir == "" || *apply == "" || *gcloud == "" || *output == "" || !filepath.IsAbs(*output) {
		run.errorf("close-failed-review requires --state-dir, --apply-operation, --gcloud and an absolute --output")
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
	encoded, review, err := client.ReviewFailedDisposableApply(run.environment.Context, gcp.FailedApplyCloseReviewOptions{Directory: directory, ApplyOperationID: *apply, OperationID: operation})
	if err != nil {
		run.errorf("close review refused: %v", err)
		return ExitPreconditionFailed
	}
	digest, err := review.SHA256()
	if err != nil || writeExclusive(*output, encoded) != nil {
		run.errorf("close review not written; %s must not already exist", *output)
		return ExitPreconditionFailed
	}
	run.outputf("Close review for failed disposable apply %s (environment %s, project %s).", review.ApplyOperationID, review.Environment, review.Project)
	run.outputf("  held lock: generation %d, lease ended %s, closable from %s", review.Lock.Generation, review.Lock.LeaseUntil.Format("2006-01-02T15:04:05Z"), review.Lock.ClosableAt.Format("2006-01-02T15:04:05Z"))
	for _, r := range review.Resources {
		run.outputf("  created: %-28s %-24s %s", r.Kind, r.Step, r.Name)
	}
	for _, step := range review.Uncertain {
		run.outputf("  uncertain (may exist, never deleted by teardown): %s", step)
	}
	run.outputf("Review valid until %s. SHA-256 %s", review.ValidUntil.Format("2006-01-02T15:04:05Z"), digest)
	run.outputf("To release the failed apply's lock and record this closure, run:")
	run.outputf("  ctrldb provision close-failed --review %s --state-dir %s --gcloud %s --confirm-review %s --confirm-environment %s --confirm-operation %s", *output, *stateDir, *gcloud, digest, review.Environment, review.OperationID)
	return ExitOK
}

// provisioningCloseFailed releases one reviewed failed apply's expired lock
// and records the closure. It is a live mutation, so it is refused unless the
// build enables live apply, and it requires the review digest, environment
// and operation typed back.
func (run *invocation) provisioningCloseFailed(args []string) int {
	if liveApply != "enabled" {
		run.errorf("%s", LiveApplyRefusal)
		return ExitApprovalRequired
	}
	set := newFlagSet("provision close-failed", run.stderr)
	reviewPath := set.String("review", "", "the close review file")
	stateDir := set.String("state-dir", "", "the failed apply's private state directory")
	gcloud := set.String("gcloud", "", "absolute path of the reviewed gcloud executable")
	confirmReview := set.String("confirm-review", "", "full SHA-256 of the review, typed to confirm")
	confirmEnvironment := set.String("confirm-environment", "", "environment name, typed to confirm")
	confirmOperation := set.String("confirm-operation", "", "close operation ID from the review")
	if err := set.Parse(args); err != nil || set.NArg() != 0 || *reviewPath == "" || *stateDir == "" || *gcloud == "" || *confirmReview == "" || *confirmEnvironment == "" || *confirmOperation == "" {
		run.errorf("close-failed requires --review, --state-dir, --gcloud, --confirm-review, --confirm-environment and --confirm-operation")
		return ExitUsage
	}
	raw, err := readTeardownReviewFile(*reviewPath)
	if err != nil {
		run.errorf("close review unreadable: %v", err)
		return ExitPreconditionFailed
	}
	review, err := provision.ParseFailedApplyCloseReview(raw)
	if err != nil {
		run.errorf("close review rejected: %v", err)
		return ExitPreconditionFailed
	}
	approval, err := control.PrepareFailedApplyCloseApproval(raw, *confirmOperation, review.Account, *confirmReview, *confirmEnvironment, run.environment.Now().UTC())
	if err != nil {
		run.errorf("typed confirmation does not match a current review: %v", err)
		return ExitApprovalRequired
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
	run.outputf("Closing failed apply %s (operation %s); the lock is re-read and released only if unchanged.", review.ApplyOperationID, review.OperationID)
	closure, err := client.CloseFailedDisposableApply(run.environment.Context, gcp.FailedApplyCloseOptions{Approval: approval, Directory: directory, Version: Version})
	if err != nil {
		run.errorf("%v", err)
		run.errorf("records are in %s; follow the incident procedure before any new operation", *stateDir)
		return ExitPartial
	}
	run.outputf("Failed apply closed; lock released (generation %d). Review teardown next: ctrldb provision teardown-review --state-dir %s --apply-operation %s --gcloud %s --output <path>", closure.Released.Generation, *stateDir, review.ApplyOperationID, *gcloud)
	return ExitOK
}
