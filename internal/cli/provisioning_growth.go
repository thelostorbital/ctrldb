// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/gcp"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func growthArtifactHash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func growthOutputPaths(output string) []string {
	return []string{output + ".current.json", output + ".increment.json", output + ".evidence.json", output}
}
func growthOutputsAbsent(output string) bool {
	if !filepath.IsAbs(output) {
		return false
	}
	for _, path := range growthOutputPaths(output) {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}

type growthReviewFiles struct{ review, current, increment, evidence []byte }

// Write the review last. A failed write preserves partial forensic artifacts
// and never overwrites or removes a file that might belong to another attempt.
func (run *invocation) writeGrowthReview(output string, files growthReviewFiles, notBefore time.Time) (provision.DiskGrowthReview, error) {
	fail := func() (provision.DiskGrowthReview, error) {
		return provision.DiskGrowthReview{}, errors.New("growth review bundle incomplete; preserve partial outputs and use a new output path")
	}
	review, err := provision.ParseDiskGrowthReview(files.review)
	if err != nil || !growthOutputsAbsent(output) || len(files.current) == 0 || len(files.current) > control.MaxEnvelopeBytes || len(files.increment) == 0 || len(files.increment) > control.MaxEnvelopeBytes || len(files.evidence) == 0 || len(files.evidence) > 128<<10 || !json.Valid(files.current) || !json.Valid(files.increment) || !json.Valid(files.evidence) || growthArtifactHash(files.current) != review.Cost.CurrentForecastSHA256 || growthArtifactHash(files.increment) != review.Cost.IncrementForecastSHA256 {
		return fail()
	}
	var evidence struct{ Schema, ReviewSHA256 string }
	if json.Unmarshal(files.evidence, &evidence) != nil || evidence.Schema != "DiskGrowthReviewEvidenceV1" || evidence.ReviewSHA256 != growthArtifactHash(files.review) {
		return fail()
	}
	last := notBefore
	for i, raw := range [][]byte{files.current, files.increment, files.evidence, files.review} {
		now, err := run.deploymentConsentTime(last)
		if err != nil || run.environment.Context.Err() != nil || !review.ValidAt(now) {
			return fail()
		}
		if writeExclusive(growthOutputPaths(output)[i], raw) != nil {
			return fail()
		}
		last = now
	}
	now, err := run.deploymentConsentTime(last)
	if err != nil || run.environment.Context.Err() != nil || !review.ValidAt(now) {
		return fail()
	}
	return review, nil
}

func (run *invocation) provisioningGrowthReview(args []string) int {
	set := newFlagSet("provision grow-review", run.stderr)
	state := set.String("state-dir", "", "completed apply and recovery records")
	apply := set.String("apply-operation", "", "completed apply operation")
	recovery := set.String("recovery-operation", "", "verified restore rehearsal operation")
	account := set.String("account", "", "explicit authenticated account")
	project := set.String("project", "", "explicit project")
	size := set.Int64("new-size-gib", 0, "larger permanent data-disk capacity in GiB")
	workload := set.String("workload", "", "absolute path to explicit DiskGrowthWorkloadInputV1 JSON")
	executable := set.String("gcloud", "", "absolute reviewed gcloud executable")
	output := set.String("output", "", "absolute create-only review path; three sidecars are also written")
	if err := set.Parse(args); err != nil || set.NArg() != 0 || *state == "" || *apply == "" || *recovery == "" || *account == "" || *project == "" || *size < 2 || *size > 65536 || !filepath.IsAbs(*workload) || !filepath.IsAbs(*executable) || !filepath.IsAbs(*output) {
		run.errorf("grow-review requires --state-dir, --apply-operation, --recovery-operation, --account, --project, --new-size-gib, --workload, --gcloud and --output; file paths must be absolute")
		return ExitUsage
	}
	started, err := run.deploymentConsentTime(time.Time{})
	if err != nil || run.environment.Context.Err() != nil || !growthOutputsAbsent(*output) {
		run.errorf("growth output or a sidecar already exists, or the operation is canceled")
		return ExitPreconditionFailed
	}
	directory, err := control.NewStateDirectory(*state)
	if err != nil {
		run.errorf("state directory rejected: %v", err)
		return ExitPreconditionFailed
	}
	input, err := readLocalArtifact(*workload, 128<<10)
	if err != nil {
		run.errorf("growth workload unreadable: %v", err)
		return ExitPreconditionFailed
	}
	client, err := run.readClient(*executable)
	if err != nil {
		run.errorf("%v", err)
		return ExitPreconditionFailed
	}
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return ExitError
	}
	preview, err := client.ReviewDiskGrowth(run.environment.Context, gcp.DiskGrowthPreviewOptions{Directory: directory, Account: *account, Project: *project, ApplyOperationID: *apply, RecoveryOperationID: *recovery, OperationID: "op-" + hex.EncodeToString(nonce[:]), NewSizeGiB: *size, WorkloadJSON: input})
	if err != nil {
		run.errorf("growth review refused: %v", err)
		return ExitPreconditionFailed
	}
	review, err := run.writeGrowthReview(*output, growthReviewFiles{preview.JSON(), preview.CurrentForecastJSON(), preview.IncrementForecastJSON(), preview.EvidenceJSON()}, started)
	if err != nil {
		run.errorf("%v", err)
		return ExitPreconditionFailed
	}
	digest, err := review.SHA256()
	if err != nil {
		return ExitPreconditionFailed
	}
	run.outputf("Data-disk growth review for %s in %s: %d → %d GiB. Expansion is irreversible and adds a recurring charge.", review.Environment, review.Project, review.OldSizeGiB, review.NewSizeGiB)
	run.outputf("Monthly forecast: USD %s current + %s increment = %s total; assumptions do not guarantee the final bill.", formatMicros(review.Cost.CurrentMonthlyMicros), formatMicros(review.Cost.IncrementMonthlyMicros), formatMicros(review.Cost.TotalMonthlyMicros))
	run.outputf("Review: %s; SHA-256 %s; operation %s; expires %s.", *output, digest, review.OperationID, review.ValidUntil.Format(time.RFC3339Nano))
	run.outputf("Forecasts: %s.current.json and %s.increment.json; evidence: %s.evidence.json.", *output, *output, *output)
	run.outputf("Inspect all files, then use provision grow-approve with the review hash, environment, operation and explicit consequences. Execution with provision grow-execute requires a live-enabled build and fresh admission.")
	return ExitOK
}

// Local consent has no live-build requirement and makes no provider calls.
func (run *invocation) provisioningGrowthApprove(args []string) int {
	set := newFlagSet("provision grow-approve", run.stderr)
	reviewPath := set.String("review", "", "absolute canonical growth review path")
	currentPath := set.String("current-forecast", "", "exact current monthly forecast")
	incrementPath := set.String("increment-forecast", "", "exact incremental forecast")
	account := set.String("account", "", "explicit approving account")
	project := set.String("project", "", "explicit reviewed project")
	digest := set.String("confirm-review", "", "full reviewed SHA-256")
	environment := set.String("confirm-environment", "", "reviewed environment")
	operation := set.String("confirm-operation", "", "reviewed growth operation")
	irreversible := set.Bool("accept-irreversible", false, "accept that this disk expansion cannot be reversed")
	recurring := set.Bool("accept-recurring-charge", false, "accept the recurring cost and forecast assumptions")
	output := set.String("approval-out", "", "absolute create-only local consent path")
	if err := set.Parse(args); err != nil || set.NArg() != 0 || !filepath.IsAbs(*reviewPath) || !filepath.IsAbs(*currentPath) || !filepath.IsAbs(*incrementPath) || !filepath.IsAbs(*output) || *account == "" || *project == "" || *digest == "" || *environment == "" || *operation == "" || !*irreversible || !*recurring {
		return ExitUsage
	}
	if run.environment.Context.Err() != nil {
		return ExitPreconditionFailed
	}
	raw, err := readLocalArtifact(*reviewPath, control.MaxEnvelopeBytes)
	if err != nil {
		run.errorf("growth review unreadable: %v", err)
		return ExitPreconditionFailed
	}
	review, err := provision.ParseDiskGrowthReview(raw)
	if err != nil {
		run.errorf("growth review rejected: %v", err)
		return ExitPreconditionFailed
	}
	current, err := readLocalArtifact(*currentPath, control.MaxEnvelopeBytes)
	if err != nil {
		run.errorf("current forecast unreadable: %v", err)
		return ExitPreconditionFailed
	}
	increment, err := readLocalArtifact(*incrementPath, control.MaxEnvelopeBytes)
	if err != nil {
		run.errorf("increment forecast unreadable: %v", err)
		return ExitPreconditionFailed
	}
	if review.Account != *account || review.Project != *project || !json.Valid(current) || !json.Valid(increment) || growthArtifactHash(current) != review.Cost.CurrentForecastSHA256 || growthArtifactHash(increment) != review.Cost.IncrementForecastSHA256 {
		run.errorf("review scope or forecast hashes do not match")
		return ExitApprovalRequired
	}
	now, err := run.deploymentConsentTime(time.Time{})
	if err != nil {
		return ExitPreconditionFailed
	}
	approval, err := control.PrepareDiskGrowthApproval(raw, *operation, *account, *digest, *environment, now)
	if err != nil {
		run.errorf("growth confirmation rejected: %v", err)
		return ExitApprovalRequired
	}
	before, err := run.deploymentConsentTime(now)
	if err != nil || run.environment.Context.Err() != nil || !approval.ValidAt(before) {
		return ExitStalePlan
	}
	if err := writeExclusive(*output, approval.JSON()); err != nil {
		run.errorf("write local growth consent: %v", err)
		return ExitError
	}
	after, err := run.deploymentConsentTime(before)
	if err != nil || run.environment.Context.Err() != nil || !approval.ValidAt(after) {
		run.errorf("consent was written but completion is unverified; preserve it for inspection")
		return ExitStalePlan
	}
	run.outputf("Recorded local growth consent for %s; approval SHA-256 %s; expires %s.", approval.Scope().OperationID, approval.Scope().EnvelopeSHA256, approval.ValidUntil().Format(time.RFC3339Nano))
	run.outputf("Execution admission is not established. Execution with provision grow-execute requires a live-enabled build and fresh admission.")
	return ExitOK
}
