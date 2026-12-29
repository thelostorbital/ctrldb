// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/gcp"
)

// provisioningVerify checks what apply leaves to follow up: the first DR copy
// run, the host's own heartbeat and the installed alert policies. It reads
// records and the provider only. A pending check is rerun later; a failed one
// follows the incident procedure. Nothing is torn down, retried or replaced.
func (run *invocation) provisioningVerify(args []string) int {
	set := newFlagSet("provision verify", run.stderr)
	stateDir := set.String("state-dir", "", "the completed apply's private state directory")
	apply := set.String("apply-operation", "", "operation ID of the completed apply")
	gcloud := set.String("gcloud", "", "absolute path of the reviewed gcloud executable")
	if err := set.Parse(args); err != nil || set.NArg() != 0 || *stateDir == "" || *apply == "" || *gcloud == "" {
		run.errorf("verify requires --state-dir, --apply-operation and --gcloud")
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
	v, err := client.VerifyDeployment(run.environment.Context, gcp.VerifyOptions{Directory: directory, ApplyOperationID: *apply})
	if err != nil {
		run.errorf("verification refused: %v", err)
		return ExitPreconditionFailed
	}
	run.outputf("Follow-up checks for environment %s (apply %s) at %s:", v.Environment, v.OperationID, v.CheckedAt.Format("2006-01-02T15:04:05Z"))
	run.outputf("  DR copy:      %s; %s", v.DRCopy.State, v.DRCopy.Detail)
	run.outputf("  heartbeat:    %s; %s", v.Heartbeat.State, v.Heartbeat.Detail)
	run.outputf("  alerts:       %s; %s", v.Alerts.State, v.Alerts.Detail)
	run.outputf("  firewalls:    %s; %s", v.Firewalls.State, v.Firewalls.Detail)
	run.outputf("  backup tags:  %s; %s", v.BackupTags.State, v.BackupTags.Detail)
	switch {
	case v.Failed():
		run.errorf("a follow-up check failed; the deployment was left in place; follow the incident procedure")
		return ExitVerificationFailed
	case !v.Verified():
		run.outputf("Some checks are still pending; run provision verify again later.")
		return ExitPartial
	}
	run.outputf("Every follow-up check passed.")
	return ExitOK
}
