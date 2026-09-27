// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

func (run *invocation) showProvisioning(args []string) int {
	set := newFlagSet("provision show", run.stderr)
	path := set.String("plan", "", "saved deployment review artifact")
	asJSON := set.Bool("json", false, "emit ProvisioningReviewV1 JSON")
	if err := set.Parse(args); err != nil || set.NArg() != 0 || *path == "" {
		return ExitUsage
	}
	data, err := readLocalArtifact(*path, provision.MaxPlanBytes)
	if err != nil {
		run.errorf("read deployment plan: %v", err)
		return ExitPreconditionFailed
	}
	plan, err := provision.Parse(data)
	if err != nil {
		run.errorf("deployment review rejected: %v", err)
		return ExitPreconditionFailed
	}
	now, err := run.sampleTime(time.Time{})
	if err != nil {
		run.errorf("deployment review clock unavailable")
		return ExitPreconditionFailed
	}
	review, err := plan.Review(now)
	if err != nil {
		run.errorf("deployment review unavailable: %v", err)
		return ExitPreconditionFailed
	}
	if *asJSON {
		return run.writeJSON(review)
	}
	run.outputf("Deployment review: %s / %s", review.Project, review.Environment)
	run.outputf("Account: %s", review.Account)
	run.outputf("Document SHA-256: %s", review.DocumentSHA256)
	run.outputf("Proposed policy SHA-256: %s; stored approval not verified", review.PolicySHA256)
	run.outputf("Saved validity: %s; expires %s", review.Validity, review.ExpiresAt.Format(time.RFC3339))
	run.outputf("Saved observations: %s; fresh provider revalidation required (observed evidence expires %s)", review.EvidenceValidity, review.EvidenceExpiresAt.Format(time.RFC3339))
	if review.BootImage != nil {
		run.outputf("Boot image: %s/%s (numeric ID %s)", review.BootImage.ImageProject, review.BootImage.Image.Name, review.BootImage.Image.ID)
	}
	run.outputf("Monthly cost policy: ceiling USD %d.%06d/month; enforce=%t; deployment estimate unavailable", review.MonthlyCostCeilingMicros/1_000_000, review.MonthlyCostCeilingMicros%1_000_000, review.EnforceCostCeiling)
	run.outputf("Execution unavailable; this inspection does not authorize apply")
	for _, resource := range review.Resources {
		run.outputf("Resource %s: %s %s (%s)", resource.ID, resource.Kind, resource.Name, resource.Location)
	}
	for _, requirement := range review.NetworkPermissions {
		for _, target := range requirement.Targets {
			run.outputf("Required for %s: %s on %s %s (%s); not verified", requirement.ResourceID, target.Permission, target.Kind, target.Name, target.Location)
		}
	}
	for _, target := range review.HostResourceReads.Targets {
		run.outputf("Required host read for %s: %s on %s %s/%s (%s); not verified", review.HostResourceReads.Principal, target.Permission, target.Kind, target.Project, target.Name, target.Location)
	}
	for _, step := range review.Steps {
		run.outputf("Step %s: %s; verify %s", step.ID, step.Action, step.Verification)
	}
	for _, blocker := range review.Blockers {
		run.outputf("Blocked: %s", blocker)
	}
	return ExitOK
}
