// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/gcp"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func vmReviewOutputPaths(output string) []string {
	return []string{output + ".running.json", output + ".retained.json", output + ".evidence.json", output}
}

func vmReviewOutputsAbsent(output string) bool {
	if !filepath.IsAbs(output) {
		return false
	}
	for _, path := range vmReviewOutputPaths(output) {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}

type vmReviewFiles struct{ review, running, retained, evidence []byte }

// The review is written last; partial artifacts survive for investigation.
func (run *invocation) writeVMReview(output string, files vmReviewFiles, notBefore time.Time) (provision.VMMaintenanceReview, error) {
	fail := func() (provision.VMMaintenanceReview, error) {
		return provision.VMMaintenanceReview{}, errors.New("VM review bundle incomplete; preserve partial outputs and use a new output path")
	}
	review, err := provision.ParseVMMaintenanceReview(files.review)
	if err != nil || !vmReviewOutputsAbsent(output) || len(files.running) == 0 || len(files.running) > control.MaxEnvelopeBytes || len(files.retained) == 0 || len(files.retained) > control.MaxEnvelopeBytes || len(files.evidence) == 0 || len(files.evidence) > 128<<10 || !json.Valid(files.running) || !json.Valid(files.retained) || !json.Valid(files.evidence) || growthArtifactHash(files.running) != review.Cost.RunningForecastSHA256 || growthArtifactHash(files.retained) != review.Cost.RetainedForecastSHA256 {
		return fail()
	}
	var evidence struct {
		Schema, ReviewSHA256   string
		ObservedAt, ValidUntil time.Time
	}
	if json.Unmarshal(files.evidence, &evidence) != nil || evidence.Schema != "OriginalVMMaintenancePreviewEvidenceV1" || evidence.ReviewSHA256 != growthArtifactHash(files.review) || !evidence.ObservedAt.Equal(review.CreatedAt) || evidence.ValidUntil.After(review.ValidUntil) || evidence.ValidUntil.After(review.Cost.ValidUntil) {
		return fail()
	}
	last := notBefore
	for i, raw := range [][]byte{files.running, files.retained, files.evidence, files.review} {
		now, err := run.deploymentConsentTime(last)
		// The bundle was completed while every observation was fresh; writing it
		// needs the review's consent window, not the one-minute observations
		// (owner decision, 5 Dec 2026).
		if err != nil || run.environment.Context.Err() != nil || !review.ValidAt(now) || now.Before(evidence.ObservedAt) {
			return fail()
		}
		if writeExclusive(vmReviewOutputPaths(output)[i], raw) != nil {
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

func (run *invocation) provisioningVMInspectionReview(args []string) int {
	set := newFlagSet("provision vm-inspection-review", run.stderr)
	state := set.String("state-dir", "", "absolute completed apply state directory")
	apply := set.String("apply-operation", "", "completed original apply operation")
	operation := set.String("operation", "", "new inspection operation ID")
	account := set.String("account", "", "explicit authenticated account")
	project := set.String("project", "", "explicit project")
	executable := set.String("gcloud", "", "absolute reviewed gcloud executable")
	output := set.String("output", "", "absolute create-only inspection review path")
	if err := set.Parse(args); err != nil || set.NArg() != 0 || !filepath.IsAbs(*state) || !filepath.IsAbs(*executable) || !filepath.IsAbs(*output) || *apply == "" || *operation == "" || *account == "" || *project == "" {
		return ExitUsage
	}
	directory, err := control.NewStateDirectory(*state)
	if err != nil {
		run.errorf("state directory rejected: %v", err)
		return ExitPreconditionFailed
	}
	client, err := run.readClient(*executable)
	if err != nil {
		run.errorf("%v", err)
		return ExitPreconditionFailed
	}
	preview, err := client.ReviewOriginalHostInspectionAccess(run.environment.Context, gcp.OriginalHostInspectionAccessReviewOptions{Directory: directory, Account: *account, Project: *project, ApplyOperationID: *apply, OperationID: *operation})
	if err != nil {
		run.errorf("inspection proposal refused: %v", err)
		return ExitPreconditionFailed
	}
	review, err := provision.ParseHostInspectionReview(preview.JSON())
	if err != nil {
		return ExitPreconditionFailed
	}
	now, err := run.deploymentConsentTime(review.CreatedAt)
	if err != nil || run.environment.Context.Err() != nil || !review.ValidAt(now) {
		return ExitStalePlan
	}
	if err := writeExclusive(*output, preview.JSON()); err != nil {
		run.errorf("write inspection review: %v", err)
		return ExitError
	}
	after, err := run.deploymentConsentTime(now)
	if err != nil || run.environment.Context.Err() != nil || !review.ValidAt(after) {
		run.errorf("inspection proposal written but completion is unverified; preserve the artifact")
		return ExitStalePlan
	}
	run.outputf("Inspection access proposal for %s in %s: temporary OS Login administrator certificate, limited to %d seconds of controller use.", review.Instance.Name, review.Environment, review.CredentialLifetimeSeconds)
	run.outputf("Review: %s; SHA-256 %s; operation %s; expires %s.", *output, growthArtifactHash(preview.JSON()), review.OperationID, review.ValidUntil.Format(time.RFC3339Nano))
	run.outputf("Inspect the proposal, then use provision vm-inspection-approve to consent to certificate issuance. VM actions require a separate review and approval.")
	return ExitOK
}

// Both consent commands are local and cannot issue credentials or change a VM.
func (run *invocation) provisioningVMApprove(args []string, inspection bool) int {
	command := "vm-approve"
	if inspection {
		command = "vm-inspection-approve"
	}
	set := newFlagSet("provision "+command, run.stderr)
	reviewPath := set.String("review", "", "absolute canonical review path")
	account := set.String("account", "", "explicit approving account")
	project := set.String("project", "", "explicit reviewed project")
	digest := set.String("confirm-review", "", "full reviewed SHA-256")
	environment := set.String("confirm-environment", "", "reviewed environment")
	operation := set.String("confirm-operation", "", "reviewed operation")
	output := set.String("approval-out", "", "absolute create-only local consent path")
	var certificate, downtime, gap, recurring, recovery bool
	var runningPath, retainedPath, action string
	set.BoolVar(&certificate, "accept-admin-certificate", false, "consent to temporary OS Login administrator certificates for the reviewed inspection or VM action, including post-start recovery")
	if !inspection {
		set.StringVar(&runningPath, "running-forecast", "", "absolute exact running monthly forecast")
		set.StringVar(&retainedPath, "retained-forecast", "", "absolute exact retained monthly forecast")
		set.StringVar(&action, "confirm-action", "", "exact reviewed stop, start or restart action")
		set.BoolVar(&downtime, "accept-downtime", false, "accept database downtime")
		set.BoolVar(&gap, "accept-pitr-gap", false, "accept the PITR protection gap when PITR is enabled")
		set.BoolVar(&recurring, "accept-recurring-charge", false, "accept retained infrastructure charges and forecast assumptions")
		set.BoolVar(&recovery, "accept-manual-recovery", false, "accept manual recovery after an uncertain or failed operation")
	}
	if err := set.Parse(args); err != nil || set.NArg() != 0 || !filepath.IsAbs(*reviewPath) || !filepath.IsAbs(*output) || *account == "" || *project == "" || *digest == "" || *environment == "" || *operation == "" || !certificate || !inspection && (!filepath.IsAbs(runningPath) || !filepath.IsAbs(retainedPath) || action == "" || !downtime || !recurring || !recovery) {
		return ExitUsage
	}
	if run.environment.Context.Err() != nil {
		return ExitPreconditionFailed
	}
	raw, err := readLocalArtifact(*reviewPath, control.MaxEnvelopeBytes)
	if err != nil {
		run.errorf("review unreadable: %v", err)
		return ExitPreconditionFailed
	}
	now, err := run.deploymentConsentTime(time.Time{})
	if err != nil {
		return ExitPreconditionFailed
	}
	var approval control.DeploymentApproval
	if inspection {
		review, parseErr := provision.ParseHostInspectionReview(raw)
		if parseErr != nil || review.Purpose != provision.HostInspectionVMMaintenancePurpose || review.Account != *account || review.Project != *project {
			run.errorf("inspection review does not match the explicit scope")
			return ExitApprovalRequired
		}
		approval, err = control.PrepareHostInspectionApproval(raw, *operation, *account, *digest, *environment, now)
	} else {
		review, parseErr := provision.ParseVMMaintenanceReview(raw)
		if parseErr != nil || review.Account != *account || review.Project != *project || review.Action != action || review.PITREnabled && !gap {
			run.errorf("VM review scope, action or PITR acknowledgement does not match")
			return ExitApprovalRequired
		}
		running, readErr := readLocalArtifact(runningPath, control.MaxEnvelopeBytes)
		if readErr != nil {
			run.errorf("running forecast unreadable: %v", readErr)
			return ExitPreconditionFailed
		}
		retained, readErr := readLocalArtifact(retainedPath, control.MaxEnvelopeBytes)
		if readErr != nil {
			run.errorf("retained forecast unreadable: %v", readErr)
			return ExitPreconditionFailed
		}
		if !json.Valid(running) || !json.Valid(retained) || growthArtifactHash(running) != review.Cost.RunningForecastSHA256 || growthArtifactHash(retained) != review.Cost.RetainedForecastSHA256 {
			run.errorf("forecast hashes do not match the VM review")
			return ExitApprovalRequired
		}
		approval, err = control.PrepareVMMaintenanceApproval(raw, *operation, *account, *digest, *environment, now)
	}
	if err != nil {
		run.errorf("confirmation rejected: %v", err)
		return ExitApprovalRequired
	}
	before, err := run.deploymentConsentTime(now)
	if err != nil || run.environment.Context.Err() != nil || !approval.ValidAt(before) {
		return ExitStalePlan
	}
	if err := writeExclusive(*output, approval.JSON()); err != nil {
		run.errorf("write local consent: %v", err)
		return ExitError
	}
	after, err := run.deploymentConsentTime(before)
	if err != nil || run.environment.Context.Err() != nil || !approval.ValidAt(after) {
		run.errorf("consent written but completion is unverified; preserve the artifact")
		return ExitStalePlan
	}
	run.outputf("Recorded local consent for %s; approval SHA-256 %s; expires %s.", approval.Scope().OperationID, approval.Scope().EnvelopeSHA256, approval.ValidUntil().Format(time.RFC3339Nano))
	run.outputf("Execution admission is not established; fresh owned revalidation is required before any provider mutation.")
	return ExitOK
}

func (run *invocation) provisioningVMReviewPrepare(args []string) int {
	if liveApply != "enabled" {
		run.errorf("%s", LiveApplyRefusal)
		return ExitApprovalRequired
	}
	set := newFlagSet("provision vm-review-prepare", run.stderr)
	approvalPath := set.String("inspection-approval", "", "absolute saved inspection consent")
	state := set.String("state-dir", "", "absolute original apply and recovery state directory")
	recovery := set.String("recovery-operation", "", "verified restore rehearsal operation")
	operation := set.String("operation", "", "new VM maintenance operation ID")
	action := set.String("action", "", "proposed stop or restart action")
	workload := set.String("workload", "", "absolute OriginalVMMaintenanceWorkloadInputV1 path")
	account := set.String("account", "", "explicit approved account")
	project := set.String("project", "", "explicit approved project")
	executable := set.String("gcloud", "", "absolute reviewed gcloud executable")
	output := set.String("output", "", "absolute create-only VM review path; three sidecars are also written")
	if err := set.Parse(args); err != nil || set.NArg() != 0 || !filepath.IsAbs(*approvalPath) || !filepath.IsAbs(*state) || !filepath.IsAbs(*workload) || !filepath.IsAbs(*executable) || !filepath.IsAbs(*output) || *recovery == "" || *operation == "" || (*action != "stop" && *action != "restart") || *account == "" || *project == "" {
		return ExitUsage
	}
	started, err := run.deploymentConsentTime(time.Time{})
	if err != nil || run.environment.Context.Err() != nil || !vmReviewOutputsAbsent(*output) {
		run.errorf("review output or sidecar already exists, or the operation is canceled")
		return ExitPreconditionFailed
	}
	raw, err := readLocalArtifact(*approvalPath, control.MaxEnvelopeBytes)
	if err != nil {
		run.errorf("inspection approval unreadable: %v", err)
		return ExitPreconditionFailed
	}
	approval, err := control.ParseDeploymentApproval(raw)
	if err != nil {
		run.errorf("inspection approval rejected: %v", err)
		return ExitApprovalRequired
	}
	inspection, err := approval.ReviewedHostInspection()
	if err != nil || inspection.Purpose != provision.HostInspectionVMMaintenancePurpose || inspection.Account != *account || inspection.Project != *project {
		run.errorf("inspection approval does not match the explicit account and project")
		return ExitApprovalRequired
	}
	if !approval.ValidAt(started) {
		return ExitStalePlan
	}
	input, err := readLocalArtifact(*workload, 128<<10)
	if err != nil {
		run.errorf("VM workload unreadable: %v", err)
		return ExitPreconditionFailed
	}
	directory, err := control.NewStateDirectory(*state)
	if err != nil {
		run.errorf("state directory rejected: %v", err)
		return ExitPreconditionFailed
	}
	client, err := run.readClient(*executable)
	if err != nil {
		run.errorf("%v", err)
		return ExitPreconditionFailed
	}
	holder, err := run.operatorHolder(*account)
	if err != nil {
		run.errorf("operator session identity unavailable: %v", err)
		return ExitPreconditionFailed
	}
	result, prepareErr := client.PrepareOriginalVMMaintenanceReview(run.environment.Context, gcp.OriginalVMMaintenancePreparationOptions{
		Directory: directory, InspectionApproval: approval, RecoveryOperationID: *recovery, OperationID: *operation,
		Action: *action, WorkloadJSON: input, Holder: holder, Version: Version,
	})
	if prepareErr != nil || !result.Released {
		if prepareErr != nil {
			run.errorf("%v", prepareErr)
		}
		// The owned workflow retains any completed review in its journal.
		// An uncertain release must not advertise an actionable output bundle.
		run.errorf("inspection completion or lock release is unverified; preserve records in %s and investigate before another operation", *state)
		return ExitPartial
	}
	p := result.Preview
	review, err := run.writeVMReview(*output, vmReviewFiles{p.JSON(), p.RunningForecastJSON(), p.RetainedForecastJSON(), p.EvidenceJSON()}, started)
	if err != nil {
		run.errorf("%v; inspection lock was released; durable preparation records remain in %s", err, *state)
		return ExitPartial
	}
	run.outputf("VM %s review for %s in %s. Database downtime and manual recovery may be required; PITR enabled: %t.", review.Action, review.Instance.Name, review.Environment, review.PITREnabled)
	run.outputf("Execution consent includes temporary OS Login administrator certificates for preparation and, when starting the VM, recovery; controller use is limited to five minutes per credential.")
	run.outputf("Monthly forecast: USD %s running; USD %s retained while stopped. Forecast assumptions do not guarantee the final bill.", formatMicros(review.Cost.RunningMonthlyMicros), formatMicros(review.Cost.RetainedMonthlyMicros))
	run.outputf("Review: %s; SHA-256 %s; operation %s; expires %s.", *output, growthArtifactHash(p.JSON()), review.OperationID, review.ValidUntil.Format(time.RFC3339Nano))
	run.outputf("Forecasts: %s.running.json and %s.retained.json; evidence: %s.evidence.json.", *output, *output, *output)
	run.outputf("Inspection lock released. Inspect all files, then use provision vm-approve with the exact action, review hash and consequence acknowledgements.")
	return ExitOK
}
