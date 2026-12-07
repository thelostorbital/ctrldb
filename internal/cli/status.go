// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/gcp"
)

// DeploymentStatusReader is the read-only health and protection surface.
type DeploymentStatusReader interface {
	StatusDeployment(context.Context, gcp.VerifyOptions) (gcp.DeploymentStatus, error)
}

func (run *invocation) status(args []string) int {
	set := newFlagSet("status", run.stderr)
	state := set.String("state-dir", "", "the completed apply's private state directory")
	operation := set.String("apply-operation", "", "operation ID of the completed apply")
	executable := set.String("gcloud", "", "absolute path of the reviewed gcloud executable")
	asJSON := set.Bool("json", false, "emit DeploymentStatusV1 JSON")
	if err := set.Parse(args); err != nil || set.NArg() != 0 || *state == "" || *operation == "" || *executable == "" {
		run.errorf("status requires --state-dir, --apply-operation and --gcloud")
		return ExitUsage
	}
	directory, err := control.NewStateDirectory(*state)
	if err != nil {
		run.errorf("state directory rejected: %v", err)
		return ExitPreconditionFailed
	}
	reader := run.providers.DeploymentStatus
	if reader == nil {
		reader, err = run.readClient(*executable)
		if err != nil {
			run.errorf("%v", err)
			return ExitPreconditionFailed
		}
	}
	status, err := reader.StatusDeployment(run.environment.Context, gcp.VerifyOptions{Directory: directory, ApplyOperationID: *operation})
	now, clockErr := run.sampleTime(status.ObservedAt)
	if err != nil || clockErr != nil || run.environment.Context.Err() != nil || status.OperationID != *operation || !status.FreshAt(now) {
		run.errorf("status refused: fresh, complete observations bound to the original deployment are required")
		return ExitPreconditionFailed
	}
	code := ExitPartial
	if status.Failed() {
		code = ExitVerificationFailed
	} else if status.Healthy() {
		code = ExitOK
	}
	if *asJSON {
		if out := run.writeJSON(status); out != ExitOK {
			return out
		}
		return code
	}
	run.outputf("Status for %s (apply %s)", status.Environment, status.OperationID)
	run.outputf("Project %s; VM %s; numeric ID %s; zone %s", status.Project, status.Instance, status.InstanceID, status.Zone)
	run.outputf("Observed %s; valid until %s", status.ObservedAt.Format(time.RFC3339), status.ValidUntil.Format(time.RFC3339))
	for _, check := range status.Checks {
		if check.Value != nil {
			run.outputf("  %s: %s; %.3f %s; %s", check.Name, check.State, *check.Value, check.Unit, check.Detail)
		} else {
			run.outputf("  %s: %s; %s", check.Name, check.State, check.Detail)
		}
	}
	run.outputf("  first DR copy: %s; %s", status.Followup.DRCopy.State, status.Followup.DRCopy.Detail)
	run.outputf("  heartbeat: %s; %s", status.Followup.Heartbeat.State, status.Followup.Heartbeat.Detail)
	run.outputf("  alert policies: %s; %s", status.Followup.Alerts.State, status.Followup.Alerts.Detail)
	run.outputf("  firewall rules: %s; %s", status.Followup.Firewalls.State, status.Followup.Firewalls.Detail)
	run.outputf("  backup tag bindings: %s; %s", status.Followup.BackupTags.State, status.Followup.BackupTags.Detail)
	for _, gap := range status.ProtectionGaps {
		run.outputf("  recorded protection gap: %s", gap)
	}
	run.outputf("Values are the latest observations; status thresholds do not reproduce alert-policy time windows.")
	run.outputf("Alert policy presence does not prove delivery. No resource or database state was changed.")
	return code
}
