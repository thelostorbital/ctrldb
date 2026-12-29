// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"path/filepath"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/controllerkey"
	"github.com/thelostorbital/ctrldb/internal/gcp"
)

func (run *invocation) provisioningVMRestart(args []string) int {
	if liveApply != "enabled" {
		run.errorf("%s", LiveApplyRefusal)
		return ExitApprovalRequired
	}
	set := newFlagSet("provision vm-restart", run.stderr)
	approvalPath := set.String("approval", "", "absolute saved restart approval path")
	runningPath := set.String("running-forecast", "", "absolute exact approved running forecast")
	retainedPath := set.String("retained-forecast", "", "absolute exact approved retained forecast")
	state := set.String("state-dir", "", "absolute original completed apply and recovery state directory")
	account := set.String("account", "", "explicit approved account")
	project := set.String("project", "", "explicit approved project")
	executable := set.String("gcloud", "", "absolute reviewed gcloud executable")
	publicPath := set.String("controller-public-key", "", "absolute public-key file selecting the retained enrollment signing key")
	socket := set.String("controller-agent-socket", "", "absolute SSH-agent socket holding the selected retained key")
	maxBytes := set.Int64("max-recovery-bytes", 0, "maximum recovery-verification bytes per stage, from 1 through 1099511627776")
	if err := set.Parse(args); err != nil || set.NArg() != 0 || !filepath.IsAbs(*approvalPath) || !filepath.IsAbs(*runningPath) || !filepath.IsAbs(*retainedPath) || !filepath.IsAbs(*state) || !filepath.IsAbs(*executable) || !filepath.IsAbs(*publicPath) || !filepath.IsAbs(*socket) || *account == "" || *project == "" || *maxBytes <= 0 || *maxBytes > 1<<40 {
		run.errorf("vm-restart requires --approval, --running-forecast, --retained-forecast, --state-dir, --account, --project, --gcloud, --controller-public-key, --controller-agent-socket and --max-recovery-bytes; paths must be absolute")
		return ExitUsage
	}
	if run.environment.Context.Err() != nil {
		return ExitPreconditionFailed
	}
	raw, err := readLocalArtifact(*approvalPath, control.MaxEnvelopeBytes)
	if err != nil {
		run.errorf("restart approval unreadable: %v", err)
		return ExitPreconditionFailed
	}
	approval, err := control.ParseDeploymentApproval(raw)
	if err != nil {
		run.errorf("restart approval rejected: %v", err)
		return ExitApprovalRequired
	}
	review, err := approval.ReviewedVMMaintenance()
	if err != nil || review.Action != "restart" || review.Account != *account || review.Project != *project {
		run.errorf("restart approval does not match the explicit action, account and project")
		return ExitApprovalRequired
	}
	if !review.PITREnabled {
		run.errorf("this restart workflow requires PITR enabled")
		return ExitPreconditionFailed
	}
	now, err := run.deploymentConsentTime(time.Time{})
	if err != nil || !approval.ValidAt(now) {
		return ExitStalePlan
	}
	running, err := readLocalArtifact(*runningPath, control.MaxEnvelopeBytes)
	if err != nil {
		run.errorf("running forecast unreadable: %v", err)
		return ExitPreconditionFailed
	}
	retained, err := readLocalArtifact(*retainedPath, control.MaxEnvelopeBytes)
	if err != nil {
		run.errorf("retained forecast unreadable: %v", err)
		return ExitPreconditionFailed
	}
	if growthArtifactHash(running) != review.Cost.RunningForecastSHA256 || growthArtifactHash(retained) != review.Cost.RetainedForecastSHA256 {
		run.errorf("forecast hashes do not match the approved restart review")
		return ExitApprovalRequired
	}
	directory, err := control.NewStateDirectory(*state)
	if err != nil {
		run.errorf("state directory rejected: %v", err)
		return ExitPreconditionFailed
	}
	pin, err := readControllerPublicPin(*publicPath)
	if err != nil {
		run.errorf("controller public key rejected: %v", err)
		return ExitPreconditionFailed
	}
	signer, err := controllerkey.OpenAgent(run.environment.Context, *socket, pin)
	if err != nil {
		run.errorf("selected retained controller key unavailable in the supplied agent")
		return ExitPreconditionFailed
	}
	defer func() { _ = signer.Close() }()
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
	run.outputf("Executing approved restart %s for %s in %s; temporary administrator credentials cover preparation and recovery.", review.OperationID, review.Instance.Name, review.Environment)
	result, err := client.RestartOriginalVMWithCredentials(run.environment.Context, gcp.OriginalVMRestartCredentialOptions{
		Directory: directory, Approval: approval, RunningForecastJSON: running, RetainedForecastJSON: retained,
		ControllerKey: signer, Holder: holder, Version: Version, MaxRecoveryBytes: *maxBytes,
	})
	if err != nil || !result.Released {
		if err != nil {
			run.errorf("%v", err)
		}
		run.errorf("restart completion or ownership release is unverified; preserve records in %s and follow the incident procedure; do not retry the operation", *state)
		return ExitPartial
	}
	run.outputf("Original VM restart, host recovery and PITR verified; environment lock released. Records: %s.", *state)
	return ExitOK
}
