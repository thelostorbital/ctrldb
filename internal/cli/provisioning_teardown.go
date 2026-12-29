// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/gcp"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// provisioningTeardownReview writes the canonical review of one completed
// disposable apply. It reads records and the provider only; it deletes
// nothing and its output authorizes nothing until it is typed back.
func (run *invocation) provisioningTeardownReview(args []string) int {
	set := newFlagSet("provision teardown-review", run.stderr)
	stateDir := set.String("state-dir", "", "the completed apply's private state directory")
	apply := set.String("apply-operation", "", "operation ID of the completed disposable apply")
	gcloud := set.String("gcloud", "", "absolute path of the reviewed gcloud executable")
	output := set.String("output", "", "absolute path for the new review file (created exclusively)")
	if err := set.Parse(args); err != nil || set.NArg() != 0 || *stateDir == "" || *apply == "" || *gcloud == "" || *output == "" || !filepath.IsAbs(*output) {
		run.errorf("teardown-review requires --state-dir, --apply-operation, --gcloud and an absolute --output")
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
	encoded, observed, err := client.ReviewDisposableTeardown(run.environment.Context, gcp.TeardownReviewOptions{Directory: directory, ApplyOperationID: *apply, OperationID: operation})
	if err != nil {
		run.errorf("teardown review refused: %v", err)
		return ExitPreconditionFailed
	}
	review, err := provision.ParseTeardownReview(encoded)
	if err != nil {
		run.errorf("teardown review invalid: %v", err)
		return ExitPreconditionFailed
	}
	digest, err := review.SHA256()
	if err != nil || writeExclusive(*output, encoded) != nil {
		run.errorf("teardown review not written; %s must not already exist", *output)
		return ExitPreconditionFailed
	}
	run.outputf("Teardown review for disposable environment %s in project %s (apply %s).", review.Environment, review.Project, review.ApplyOperationID)
	for _, o := range observed {
		run.outputf("  %-28s %-24s %-8s %s", o.Resource.Kind, o.Resource.Step, o.State, o.Resource.Name)
	}
	for _, kept := range review.Retained {
		run.outputf("  retained: %s — %s", kept.Name, kept.Reason)
	}
	run.outputf("Review valid until %s. SHA-256 %s", review.ValidUntil.Format("2006-01-02T15:04:05Z"), digest)
	run.outputf("To execute the reviewed protection changes and deletions above, run:")
	run.outputf("  ctrldb provision teardown --review %s --state-dir %s --gcloud %s --confirm-review %s --confirm-environment %s --confirm-operation %s", *output, *stateDir, *gcloud, digest, review.Environment, review.OperationID)
	return ExitOK
}

// provisioningTeardown deletes one reviewed disposable deployment. It is a
// live mutation, so it is refused unless the build enables live apply, and
// it requires the review digest, environment and operation typed back.
func (run *invocation) provisioningTeardown(args []string) int {
	if liveApply != "enabled" {
		run.errorf("%s", LiveApplyRefusal)
		return ExitApprovalRequired
	}
	set := newFlagSet("provision teardown", run.stderr)
	reviewPath := set.String("review", "", "the teardown review file")
	stateDir := set.String("state-dir", "", "the completed apply's private state directory")
	gcloud := set.String("gcloud", "", "absolute path of the reviewed gcloud executable")
	confirmReview := set.String("confirm-review", "", "full SHA-256 of the review, typed to confirm deletion")
	confirmEnvironment := set.String("confirm-environment", "", "environment name, typed to confirm deletion")
	confirmOperation := set.String("confirm-operation", "", "teardown operation ID from the review")
	if err := set.Parse(args); err != nil || set.NArg() != 0 || *reviewPath == "" || *stateDir == "" || *gcloud == "" || *confirmReview == "" || *confirmEnvironment == "" || *confirmOperation == "" {
		run.errorf("teardown requires --review, --state-dir, --gcloud, --confirm-review, --confirm-environment and --confirm-operation")
		return ExitUsage
	}
	raw, err := readTeardownReviewFile(*reviewPath)
	if err != nil {
		run.errorf("teardown review unreadable: %v", err)
		return ExitPreconditionFailed
	}
	review, err := provision.ParseTeardownReview(raw)
	if err != nil {
		run.errorf("teardown review rejected: %v", err)
		return ExitPreconditionFailed
	}
	approval, err := control.PrepareTeardownApproval(raw, *confirmOperation, review.Account, *confirmReview, *confirmEnvironment, run.environment.Now().UTC())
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
	holder, err := run.operatorHolder(review.Account)
	if err != nil {
		run.errorf("operator session identity unavailable: %v", err)
		return ExitPreconditionFailed
	}
	run.outputf("Deleting disposable environment %s (operation %s); every resource is re-read before its single deletion.", review.Environment, review.OperationID)
	result, err := client.TeardownDisposableDeployment(run.environment.Context, gcp.DeploymentTeardownOptions{
		Approval: approval, Directory: directory, Holder: holder, Version: Version,
		Progress: func(stage string) { run.outputf("stage: %s", stage) },
	})
	for _, o := range result.Outcomes {
		run.outputf("%s: %s %s", o.State, o.Kind, o.Name)
	}
	if err != nil {
		run.errorf("%v", err)
		run.errorf("records are in %s; follow the incident procedure before any new operation", *stateDir)
		return ExitPartial
	}
	run.outputf("Teardown complete; environment lock released.")
	return ExitOK
}

func readTeardownReviewFile(path string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, os.ErrInvalid
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 16<<20 {
		return nil, os.ErrInvalid
	}
	return os.ReadFile(path)
}
