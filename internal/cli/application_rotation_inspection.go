// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/gcp"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func (run *invocation) applicationRotationInspectionReview(args []string) int {
	set := newFlagSet("user rotate inspection-review", run.stderr)
	state := set.String("state-dir", "", "absolute completed apply state directory")
	apply := set.String("apply-operation", "", "completed original apply operation")
	operation := set.String("operation", "", "new inspection operation")
	account := set.String("account", "", "explicit account")
	project := set.String("project", "", "explicit project")
	executable := set.String("gcloud", "", "absolute reviewed gcloud executable")
	output := set.String("output", "", "absolute create-only inspection proposal")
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
	preview, err := client.ReviewOriginalApplicationRotationInspectionAccess(run.environment.Context, gcp.OriginalHostInspectionAccessReviewOptions{Directory: directory, Account: *account, Project: *project, ApplyOperationID: *apply, OperationID: *operation})
	if err != nil {
		run.errorf("rotation inspection proposal refused: %v", err)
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
		run.errorf("write inspection proposal: %v", err)
		return ExitError
	}
	after, err := run.deploymentConsentTime(now)
	if err != nil || run.environment.Context.Err() != nil || !review.ValidAt(after) {
		run.errorf("proposal written but completion is unverified; preserve the artifact")
		return ExitStalePlan
	}
	run.outputf("Application rotation inspection for %s in %s: temporary OS Login administrator certificate, limited to %d seconds of controller use.", review.Instance.Name, review.Environment, review.CredentialLifetimeSeconds)
	run.outputf("Review: %s; SHA-256 %s; operation %s; expires %s.", *output, growthArtifactHash(preview.JSON()), review.OperationID, review.ValidUntil.Format(time.RFC3339Nano))
	run.outputf("Inspect this proposal, then use user rotate inspection-approve. Rotation execution requires separate lifecycle consent.")
	return ExitOK
}

func (run *invocation) applicationRotationInspectionApprove(args []string) int {
	set := newFlagSet("user rotate inspection-approve", run.stderr)
	path := set.String("review", "", "absolute inspection proposal")
	account := set.String("account", "", "explicit account")
	project := set.String("project", "", "explicit project")
	digest := set.String("confirm-review", "", "full reviewed SHA-256")
	environment := set.String("confirm-environment", "", "reviewed environment")
	operation := set.String("confirm-operation", "", "reviewed inspection operation")
	certificate := set.Bool("accept-admin-certificate", false, "consent to temporary OS Login administrator certificate for application rotation inspection")
	output := set.String("approval-out", "", "absolute create-only inspection consent")
	if err := set.Parse(args); err != nil || set.NArg() != 0 || !filepath.IsAbs(*path) || !filepath.IsAbs(*output) || *account == "" || *project == "" || *digest == "" || *environment == "" || *operation == "" || !*certificate {
		return ExitUsage
	}
	if run.environment.Context.Err() != nil {
		return ExitPreconditionFailed
	}
	raw, err := readLocalArtifact(*path, control.MaxEnvelopeBytes)
	if err != nil {
		run.errorf("inspection proposal unreadable: %v", err)
		return ExitPreconditionFailed
	}
	review, err := provision.ParseHostInspectionReview(raw)
	if err != nil || review.Purpose != provision.HostInspectionApplicationRotationPurpose || review.Account != *account || review.Project != *project {
		run.errorf("inspection purpose or scope does not match")
		return ExitApprovalRequired
	}
	now, err := run.deploymentConsentTime(time.Time{})
	if err != nil {
		return ExitPreconditionFailed
	}
	approval, err := control.PrepareHostInspectionApproval(raw, *operation, *account, *digest, *environment, now)
	if err != nil {
		run.errorf("inspection confirmation rejected: %v", err)
		return ExitApprovalRequired
	}
	before, err := run.deploymentConsentTime(now)
	if err != nil || run.environment.Context.Err() != nil || !approval.ValidAt(before) {
		return ExitStalePlan
	}
	if err := writeExclusive(*output, approval.JSON()); err != nil {
		run.errorf("write inspection consent: %v", err)
		return ExitError
	}
	after, err := run.deploymentConsentTime(before)
	if err != nil || run.environment.Context.Err() != nil || !approval.ValidAt(after) {
		run.errorf("consent written but completion is unverified; preserve the artifact")
		return ExitStalePlan
	}
	run.outputf("Recorded application rotation inspection consent for %s; approval SHA-256 %s; expires %s.", approval.Scope().OperationID, approval.Scope().EnvelopeSHA256, approval.ValidUntil().Format(time.RFC3339Nano))
	run.outputf("Execution admission is not established. This consent permits temporary credentials for inspection only.")
	return ExitOK
}

type applicationRotationPolicyInput struct {
	Schema                string                                     `json:"schema"`
	ReviewValiditySeconds int64                                      `json:"reviewValiditySeconds"`
	Lifecycle             hostoperation.ApplicationRotationLifecycle `json:"lifecycle"`
}

func parseApplicationRotationPolicy(raw []byte) (applicationRotationPolicyInput, error) {
	fail := func() (applicationRotationPolicyInput, error) {
		return applicationRotationPolicyInput{}, errors.New("rotation policy must be complete canonical JSON with a supported lifecycle and consent duration")
	}
	var input applicationRotationPolicyInput
	if len(raw) == 0 || len(raw) > 128<<10 || json.Unmarshal(raw, &input) != nil || input.Schema != "ApplicationRotationPolicyInputV1" || input.ReviewValiditySeconds < 1 || input.ReviewValiditySeconds > 14400 {
		return fail()
	}
	var compact bytes.Buffer
	canonical, err := json.Marshal(input)
	if err != nil || json.Compact(&compact, raw) != nil || !bytes.Equal(canonical, compact.Bytes()) || !input.Lifecycle.ValidFor(time.Duration(input.ReviewValiditySeconds)*time.Second) {
		return fail()
	}
	return input, nil
}

func rotationReviewOutputsAbsent(output string) bool {
	if !filepath.IsAbs(output) {
		return false
	}
	for _, path := range []string{output + ".evidence.json", output} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}

func (run *invocation) writeRotationReview(output string, raw, evidence []byte, notBefore time.Time) (hostoperation.ApplicationRotationReview, error) {
	fail := func() (hostoperation.ApplicationRotationReview, error) {
		return hostoperation.ApplicationRotationReview{}, errors.New("rotation review bundle incomplete; preserve partial outputs and use a new path")
	}
	var header struct {
		CreatedAt time.Time `json:"createdAt"`
	}
	if json.Unmarshal(raw, &header) != nil {
		return fail()
	}
	review, err := hostoperation.ParseApplicationRotationReview(raw, header.CreatedAt)
	var e struct {
		Schema       string    `json:"schema"`
		ReviewSHA256 string    `json:"reviewSHA256"`
		ObservedAt   time.Time `json:"observedAt"`
		ValidUntil   time.Time `json:"validUntil"`
	}
	if err != nil || review.Schema != "ApplicationRotationReviewV2" || len(evidence) == 0 || len(evidence) > control.MaxEnvelopeBytes || json.Unmarshal(evidence, &e) != nil || e.Schema != "OriginalApplicationRotationPreviewEvidenceV1" || e.ReviewSHA256 != growthArtifactHash(raw) || !e.ObservedAt.Equal(review.CreatedAt) || e.ValidUntil.After(review.ValidUntil) || !rotationReviewOutputsAbsent(output) {
		return fail()
	}
	last := notBefore
	for i, data := range [][]byte{evidence, raw} {
		now, err := run.deploymentConsentTime(last)
		if err != nil || run.environment.Context.Err() != nil || now.Before(review.CreatedAt) || !now.Before(e.ValidUntil) {
			return fail()
		}
		if err := writeExclusive([]string{output + ".evidence.json", output}[i], data); err != nil {
			return fail()
		}
		last = now
	}
	after, err := run.deploymentConsentTime(last)
	if err != nil || run.environment.Context.Err() != nil || !after.Before(e.ValidUntil) {
		return fail()
	}
	return review, nil
}

func (run *invocation) applicationRotationReviewPrepare(args []string) int {
	if liveApply != "enabled" {
		run.errorf("%s", LiveApplyRefusal)
		return ExitApprovalRequired
	}
	set := newFlagSet("user rotate review-prepare", run.stderr)
	approvalPath := set.String("inspection-approval", "", "absolute application rotation inspection consent")
	state := set.String("state-dir", "", "absolute original apply state directory")
	operation := set.String("operation", "", "new rotation operation")
	profile := set.String("logical", "", "original application profile")
	policyPath := set.String("policy", "", "absolute canonical ApplicationRotationPolicyInputV1 JSON")
	account := set.String("account", "", "explicit approved account")
	project := set.String("project", "", "explicit approved project")
	executable := set.String("gcloud", "", "absolute reviewed gcloud executable")
	output := set.String("output", "", "absolute create-only review path; evidence sidecar is also written")
	if err := set.Parse(args); err != nil || set.NArg() != 0 || !filepath.IsAbs(*approvalPath) || !filepath.IsAbs(*state) || !filepath.IsAbs(*policyPath) || !filepath.IsAbs(*executable) || !filepath.IsAbs(*output) || *operation == "" || *profile == "" || *account == "" || *project == "" {
		return ExitUsage
	}
	started, err := run.deploymentConsentTime(time.Time{})
	if err != nil || run.environment.Context.Err() != nil || !rotationReviewOutputsAbsent(*output) {
		run.errorf("review output already exists or operation is canceled")
		return ExitPreconditionFailed
	}
	raw, err := readLocalArtifact(*approvalPath, control.MaxEnvelopeBytes)
	if err != nil {
		run.errorf("inspection consent unreadable: %v", err)
		return ExitPreconditionFailed
	}
	approval, err := control.ParseDeploymentApproval(raw)
	if err != nil {
		return ExitApprovalRequired
	}
	inspection, err := approval.ReviewedHostInspection()
	if err != nil || inspection.Purpose != provision.HostInspectionApplicationRotationPurpose || inspection.Account != *account || inspection.Project != *project {
		run.errorf("rotation inspection purpose or scope does not match")
		return ExitApprovalRequired
	}
	if !approval.ValidAt(started) {
		return ExitStalePlan
	}
	policyRaw, err := readLocalArtifact(*policyPath, 128<<10)
	if err != nil {
		run.errorf("rotation policy unreadable: %v", err)
		return ExitPreconditionFailed
	}
	policy, err := parseApplicationRotationPolicy(policyRaw)
	if err != nil {
		run.errorf("%v", err)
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
		run.errorf("operator session unavailable: %v", err)
		return ExitPreconditionFailed
	}
	result, prepareErr := client.PrepareOriginalApplicationRotationReview(run.environment.Context, gcp.OriginalApplicationRotationPreparationOptions{Directory: directory, InspectionApproval: approval, OperationID: *operation, Profile: *profile, Lifecycle: policy.Lifecycle, ReviewValidity: time.Duration(policy.ReviewValiditySeconds) * time.Second, Holder: holder, Version: Version})
	if prepareErr != nil || !result.Released {
		if prepareErr != nil {
			run.errorf("%v", prepareErr)
		}
		run.errorf("inspection completion or release is unverified; preserve records in %s and investigate before another operation", *state)
		return ExitPartial
	}
	review, err := run.writeRotationReview(*output, result.Preview.JSON(), result.Preview.EvidenceJSON(), started)
	if err != nil {
		run.errorf("%v; inspection lock released; durable review records remain in %s", err, *state)
		return ExitPartial
	}
	run.outputf("Rotation review for %s in %s; inspection lock released.", review.Profile, review.Environment)
	run.outputf("Review: %s; SHA-256 %s; operation %s; expires %s.", *output, growthArtifactHash(result.Preview.JSON()), review.OperationID, review.ValidUntil.Format(time.RFC3339Nano))
	run.outputf("Evidence: %s.evidence.json; observed evidence expires %s. Execution requires fresh admission.", *output, result.Preview.EvidenceValidUntil().Format(time.RFC3339Nano))
	run.outputf("Use user rotate show to inspect the policy, then user rotate approve for exact lifecycle consent. Live rotation execution is not yet exposed.")
	return ExitOK
}
