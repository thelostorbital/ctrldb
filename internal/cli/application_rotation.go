// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"encoding/json"
	"path/filepath"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// Saved observations are proposals, never fresh execution admission.
func readRotationReview(path string) ([]byte, hostoperation.ApplicationRotationReview, error) {
	raw, err := readLocalArtifact(path, hostoperation.MaxApplicationRotationRequestBytes)
	if err != nil {
		return nil, hostoperation.ApplicationRotationReview{}, err
	}
	var header struct {
		CreatedAt time.Time `json:"createdAt"`
	}
	if json.Unmarshal(raw, &header) != nil {
		return nil, hostoperation.ApplicationRotationReview{}, hostoperation.ErrApplicationRotationRequest
	}
	review, err := hostoperation.ParseApplicationRotationReview(raw, header.CreatedAt)
	if err != nil || review.Schema != "ApplicationRotationReviewV2" {
		return nil, hostoperation.ApplicationRotationReview{}, hostoperation.ErrApplicationRotationRequest
	}
	return raw, review, nil
}

type applicationRotationDisplay struct {
	Schema                 string                                      `json:"schema"`
	ReviewSHA256           string                                      `json:"reviewSHA256"`
	Validity               string                                      `json:"validity"`
	Account                string                                      `json:"account"`
	Project                string                                      `json:"project"`
	Environment            string                                      `json:"environment"`
	OperationID            string                                      `json:"operationId"`
	ApplyOperationID       string                                      `json:"applyOperationId"`
	Profile                string                                      `json:"profile"`
	ActiveUser             string                                      `json:"activeUser"`
	StandbyUser            string                                      `json:"standbyUser"`
	Secret                 string                                      `json:"secret"`
	CreatedAt              time.Time                                   `json:"createdAt"`
	ValidUntil             time.Time                                   `json:"validUntil"`
	ObservationAt          time.Time                                   `json:"observationAt"`
	Lifecycle              *hostoperation.ApplicationRotationLifecycle `json:"lifecycle"`
	CertificateAccessLevel string                                      `json:"certificateAccessLevel"`
	CertificateUseSeconds  int64                                       `json:"certificateUseSeconds"`
	ExecutionAdmission     string                                      `json:"executionAdmission"`
	LiveExecutionAvailable bool                                        `json:"liveExecutionAvailable"`
}

func (run *invocation) applicationRotationShow(args []string) int {
	set := newFlagSet("user rotate show", run.stderr)
	path := set.String("review", "", "absolute canonical V2 review path")
	asJSON := set.Bool("json", false, "emit review summary as JSON")
	if err := set.Parse(args); err != nil || set.NArg() != 0 || !filepath.IsAbs(*path) {
		return ExitUsage
	}
	raw, review, err := readRotationReview(*path)
	if err != nil {
		run.errorf("rotation review rejected: %v", err)
		return ExitPreconditionFailed
	}
	now, err := run.deploymentConsentTime(time.Time{})
	if err != nil || run.environment.Context.Err() != nil {
		return ExitPreconditionFailed
	}
	validity := "current"
	if now.Before(review.CreatedAt) {
		validity = "not-yet-valid"
	} else if !now.Before(review.ValidUntil) {
		validity = "expired"
	}
	display := applicationRotationDisplay{
		Schema: "ApplicationRotationReviewDisplayV1", ReviewSHA256: growthArtifactHash(raw), Validity: validity,
		Account: review.Account, Project: review.Observation.Resources.Project, Environment: review.Environment,
		OperationID: review.OperationID, ApplyOperationID: review.ApplyOperationID, Profile: review.Profile,
		ActiveUser: review.ActiveUser, StandbyUser: review.StandbyUser, Secret: review.Secret,
		CreatedAt: review.CreatedAt, ValidUntil: review.ValidUntil, ObservationAt: review.Observation.ObservedAt,
		Lifecycle: review.Lifecycle, ExecutionAdmission: "not-established",
		CertificateAccessLevel: "os-admin-login", CertificateUseSeconds: int64(control.ApplicationRotationCredentialLifetime / time.Second),
	}
	if *asJSON {
		return run.writeJSON(display)
	}
	run.outputf("Application rotation: %s / %s / %s; account %s; operation %s.", display.Project, display.Environment, display.Profile, display.Account, display.OperationID)
	run.outputf("Users: %s -> %s; secret %s; original apply %s.", display.ActiveUser, display.StandbyUser, display.Secret, display.ApplyOperationID)
	run.outputf("Review SHA-256 %s; %s; expires %s. Saved observation: %s.", display.ReviewSHA256, validity, display.ValidUntil.Format(time.RFC3339Nano), display.ObservationAt.Format(time.RFC3339Nano))
	run.outputf("Execution requires temporary OS Login administrator certificates; each has at most %d seconds of controller use, bounded by its actual expiry.", display.CertificateUseSeconds)
	policy := review.Lifecycle
	run.outputf("Manual application restart; wait %d seconds. Retirement: %s; grace %d hours; allow idle consumers: %t.", policy.WaitForRestartSeconds, policy.RetirementMode, policy.GraceHours, policy.AllowIdle)
	run.outputf("Health timeout: %d seconds. Old secret version is disabled without destruction; rollback may require another manual restart.", policy.HealthTimeoutSeconds)
	for _, check := range policy.HealthChecks {
		run.outputf("Health check %s: %s; expected HTTP %d.", check.Name, check.URL, check.Expect)
	}
	run.outputf("Execution admission is not established. Live rotation orchestration is unavailable.")
	return ExitOK
}

func (run *invocation) applicationRotationApprove(args []string) int {
	set := newFlagSet("user rotate approve", run.stderr)
	path := set.String("review", "", "absolute canonical V2 review path")
	profile := set.String("logical", "", "reviewed application profile")
	account := set.String("account", "", "explicit approving account")
	project := set.String("project", "", "explicit reviewed project")
	digest := set.String("confirm-review", "", "full reviewed SHA-256")
	environment := set.String("confirm-environment", "", "reviewed environment")
	operation := set.String("confirm-operation", "", "reviewed operation")
	retirement := set.String("confirm-retirement", "", "reviewed after-grace or lock-now policy")
	restart := set.Bool("accept-manual-restart", false, "accept manual application restart and possible rollback restart")
	certificate := set.Bool("accept-admin-certificate", false, "permit temporary OS Login administrator certificates for the approved rotation")
	idle := set.Bool("accept-idle", false, "accept the reviewed allowance for idle consumers")
	output := set.String("approval-out", "", "absolute create-only consent path")
	if err := set.Parse(args); err != nil || set.NArg() != 0 || !filepath.IsAbs(*path) || !filepath.IsAbs(*output) || *profile == "" || *account == "" || *project == "" || *digest == "" || *environment == "" || *operation == "" || *retirement == "" || !*restart || !*certificate {
		return ExitUsage
	}
	if run.environment.Context.Err() != nil {
		return ExitPreconditionFailed
	}
	raw, review, err := readRotationReview(*path)
	if err != nil {
		run.errorf("rotation review rejected: %v", err)
		return ExitPreconditionFailed
	}
	if review.Profile != *profile || review.Account != *account || review.Observation.Resources.Project != *project || review.Lifecycle.RetirementMode != *retirement || review.Lifecycle.AllowIdle != *idle {
		run.errorf("rotation scope or policy does not match explicit consent")
		return ExitApprovalRequired
	}
	now, err := run.deploymentConsentTime(time.Time{})
	if err != nil {
		return ExitPreconditionFailed
	}
	if now.Before(review.CreatedAt) || !now.Before(review.ValidUntil) {
		return ExitStalePlan
	}
	approval, err := control.PrepareApplicationRotationApproval(raw, *operation, *account, *digest, *environment, now)
	if err != nil {
		run.errorf("rotation confirmation rejected: %v", err)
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
	run.outputf("Recorded local rotation consent for %s; approval SHA-256 %s; expires %s.", approval.Scope().OperationID, approval.Scope().EnvelopeSHA256, approval.ValidUntil().Format(time.RFC3339Nano))
	run.outputf("Execution admission is not established. Live rotation orchestration is unavailable.")
	return ExitOK
}
