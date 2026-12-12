// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"path/filepath"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/gcp"
)

func (run *invocation) provisioningGrowthExecute(args []string) int {
	if liveApply != "enabled" {
		run.errorf("%s", LiveApplyRefusal)
		return ExitApprovalRequired
	}
	set := newFlagSet("provision grow-execute", run.stderr)
	approvalPath := set.String("approval", "", "absolute saved growth approval path")
	currentPath := set.String("current-forecast", "", "absolute exact approved current forecast path")
	incrementPath := set.String("increment-forecast", "", "absolute exact approved increment forecast path")
	state := set.String("state-dir", "", "original completed apply and recovery state directory")
	account := set.String("account", "", "explicit approved account")
	project := set.String("project", "", "explicit approved project")
	executable := set.String("gcloud", "", "absolute reviewed gcloud executable")
	if err := set.Parse(args); err != nil || set.NArg() != 0 || !filepath.IsAbs(*approvalPath) || !filepath.IsAbs(*currentPath) || !filepath.IsAbs(*incrementPath) || !filepath.IsAbs(*state) || !filepath.IsAbs(*executable) || *account == "" || *project == "" {
		run.errorf("grow-execute requires --approval, --current-forecast, --increment-forecast, --state-dir, --account, --project and --gcloud; paths must be absolute")
		return ExitUsage
	}
	if run.environment.Context.Err() != nil {
		return ExitPreconditionFailed
	}
	raw, err := readLocalArtifact(*approvalPath, control.MaxEnvelopeBytes)
	if err != nil {
		run.errorf("growth approval unreadable: %v", err)
		return ExitPreconditionFailed
	}
	approval, err := control.ParseDeploymentApproval(raw)
	if err != nil {
		run.errorf("growth approval rejected: %v", err)
		return ExitApprovalRequired
	}
	review, err := approval.ReviewedDiskGrowth()
	if err != nil || review.Account != *account || review.Project != *project {
		run.errorf("growth approval does not match the explicit account and project")
		return ExitApprovalRequired
	}
	now, err := run.deploymentConsentTime(time.Time{})
	if err != nil || !approval.ValidAt(now) {
		return ExitStalePlan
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
	if growthArtifactHash(current) != review.Cost.CurrentForecastSHA256 || growthArtifactHash(increment) != review.Cost.IncrementForecastSHA256 {
		run.errorf("forecast hashes do not match the approved review")
		return ExitApprovalRequired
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
	run.outputf("Executing approved data-disk growth %s: %d → %d GiB in %s.", review.OperationID, review.OldSizeGiB, review.NewSizeGiB, review.Environment)
	result, err := client.GrowDeploymentDisk(run.environment.Context, gcp.DeploymentDiskGrowthOptions{
		Approval: approval, Directory: directory, CurrentForecast: current, IncrementForecast: increment,
		Holder: holder, Version: Version, Progress: func(stage string) { run.outputf("stage: %s", stage) },
	})
	if err != nil || !result.Released {
		if err != nil {
			run.errorf("%v", err)
		}
		run.errorf("growth completion is unverified; preserve records in %s and follow the incident procedure before another operation; do not retry growth", *state)
		return ExitPartial
	}
	run.outputf("Data disk and filesystem verified at %d GiB; environment lock released. Records: %s.", result.NewSizeGiB, *state)
	return ExitOK
}
