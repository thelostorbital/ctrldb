// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/runner"
)

var errDeploymentVerify = errors.New("deployment verification incomplete; it reads only a completed deployment's own records and the provider, and changes nothing")

// verifyRefusal names, in fixed text, the record or read that stopped a
// verification.
func verifyRefusal(stage string) error { return fmt.Errorf("%w: %s", errDeploymentVerify, stage) }

// VerifyOptions name the completed deployment.
type VerifyOptions struct {
	Directory        control.StateDirectory
	ApplyOperationID string
}

// VerifyCheck is one follow-up observation: verified, pending or failed.
type VerifyCheck struct {
	State  string `json:"state"`
	Detail string `json:"detail"`
}

// DeploymentVerification is the follow-up proof apply no longer waits for:
// the DR mirror's first run, the host's own heartbeat and the installed alert
// policies. A pending or failed check is reported; nothing is torn down,
// retried or replaced.
type DeploymentVerification struct {
	Schema      string      `json:"schema"`
	Environment string      `json:"environment"`
	OperationID string      `json:"operationId"`
	CheckedAt   time.Time   `json:"checkedAt"`
	DRCopy      DRCopyCheck `json:"drCopy"`
	Heartbeat   VerifyCheck `json:"heartbeat"`
	Alerts      VerifyCheck `json:"alerts"`
}

// Verified reports whether every follow-up check passed.
func (v DeploymentVerification) Verified() bool {
	return v.DRCopy.State == "verified" && v.Heartbeat.State == "verified" && v.Alerts.State == "verified"
}

// Failed reports whether any follow-up check failed.
func (v DeploymentVerification) Failed() bool {
	return v.DRCopy.State == "failed" || v.Heartbeat.State == "failed" || v.Alerts.State == "failed"
}

type verifyRecords struct {
	approval      control.DeploymentApproval
	configuration config.ProvisioningConfiguration
	number        string
	dr            DeploymentDRTransfer
	monitoring    DeploymentMonitoring
	completedAt   time.Time
}

func readVerifyRecords(directory control.StateDirectory, operation string) (verifyRecords, error) {
	fail := func(record string) (verifyRecords, error) {
		return verifyRecords{}, verifyRefusal("records > " + record)
	}
	raw, err := directory.ReadRecord("deployment-approval-"+operation+".json", control.MaxEnvelopeBytes)
	if err != nil {
		return fail("apply approval")
	}
	approval, err := control.ParseDeploymentApproval(raw)
	if err != nil || approval.WorkflowID() != domain.ProvisioningWorkflowID || approval.Scope().OperationID != operation {
		return fail("apply approval")
	}
	read := func(name string, out any) bool {
		raw, err := directory.ReadRecord(name, control.MaxEnvelopeBytes)
		return err == nil && json.Unmarshal(raw, out) == nil
	}
	gate := "deployment-storage-admission-" + operation
	var r verifyRecords
	var terminal DeploymentCompletion
	if !read(gate+".deployment-terminal-result.json", &terminal) || terminal.Schema != "DeploymentCompletionV1" || terminal.OperationID != operation {
		return fail("terminal result (apply not completed)")
	}
	if !read(gate+".dr-transfer-created.json", &r.dr) {
		return fail("DR copy job")
	}
	if !read(gate+".monitoring-installed.json", &r.monitoring) || r.monitoring.Schema != "DeploymentMonitoringV2" || !monitoringVMLabel.MatchString(r.monitoring.VM) {
		return fail("monitoring")
	}
	var plan struct {
		Manifest json.RawMessage `json:"manifest"`
	}
	number, err := approval.ReviewedProjectNumber()
	if err != nil || json.Unmarshal(approval.PlanJSON(), &plan) != nil {
		return fail("apply plan")
	}
	document, err := config.DecodeManifest(plan.Manifest)
	if err != nil {
		return fail("apply manifest")
	}
	if r.configuration, err = config.ProvisioningConfigurationFromManifest(document); err != nil {
		return fail("apply manifest")
	}
	r.approval, r.number, r.completedAt = approval, number, terminal.CompletedAt
	return r, nil
}

// VerifyDeployment observes, read-only, what apply leaves to follow up.
func (c *ReadClient) VerifyDeployment(ctx context.Context, o VerifyOptions) (DeploymentVerification, error) {
	var v DeploymentVerification
	if c == nil || c.boundary == nil || ctx == nil || ctx.Err() != nil {
		return v, verifyRefusal("inputs")
	}
	records, err := readVerifyRecords(o.Directory, o.ApplyOperationID)
	if err != nil {
		return v, err
	}
	scope := records.approval.Scope()
	settings, err := drTransferConfiguration(records.configuration)
	if err != nil {
		return v, verifyRefusal("DR copy settings")
	}
	common, err := c.readSDKIdentity(ctx, commandContext{account: scope.Account, project: scope.Project})
	if err != nil {
		return v, verifyRefusal("provider identity")
	}
	if common.projectNumber != records.number {
		return v, verifyRefusal("provider identity > project number differs from the apply")
	}
	request := func(limit int64) runner.Request {
		return runner.Request{Executable: c.executable, Environment: append([]runner.EnvironmentVariable(nil), c.environment...), Timeout: c.commandTimeout, StdoutLimitBytes: limit, StderrLimitBytes: readStderrLimit}
	}
	v = DeploymentVerification{Schema: "DeploymentVerificationV1", Environment: records.configuration.Environment(), OperationID: o.ApplyOperationID, CheckedAt: c.clock().UTC()}
	// drStage is the DR copy step in progress, named in a refusal.
	drStage := "DR copy"
	ops := drTransferOperations{
		now:   func() time.Time { return c.clock().UTC() },
		stage: func(name string) { drStage = name },
		read: func(t drTransferReadTarget) (json.RawMessage, error) {
			t.Account, t.Project, t.ProjectNumber = scope.Account, scope.Project, common.projectNumber
			out, err := c.readDRTransfer(ctx, request(4<<20), t)
			if err != nil {
				return nil, verifyRefusal(drStage + " read")
			}
			return parseDRTransferRead(out, t)
		},
	}
	if v.DRCopy, err = checkDRCopy(ops, settings, records.dr); err != nil {
		return v, verifyRefusal(drStage + " read")
	}
	published := monitoringPublishedTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber, VM: records.monitoring.VM}
	raw, err := c.readMonitoringPublished(ctx, request(256<<10), published)
	if err != nil {
		return v, verifyRefusal("heartbeat read")
	}
	seen, err := parseMonitoringPublished(raw, published)
	if err != nil {
		return v, verifyRefusal("heartbeat response")
	}
	v.Heartbeat = heartbeatCheck(seen.heartbeat, records.completedAt, c.clock().UTC())
	policies := monitoringPoliciesTarget{Account: scope.Account, Project: scope.Project, ProjectNumber: common.projectNumber, Environment: records.configuration.Environment()}
	raw, err = c.readMonitoringPolicies(ctx, request(2<<20), policies)
	if err != nil {
		return v, verifyRefusal("alert policies read")
	}
	listed, err := parseManagedPolicies(raw, policies)
	if err != nil {
		return v, verifyRefusal("alert policies response")
	}
	v.Alerts = alertPoliciesCheck(records.monitoring.Policies, listed)
	return v, nil
}

// heartbeatCheck accepts a heartbeat that is recent and not from the future.
// Before the first one arrives, a deployment completed less than the
// freshness bound ago is pending.
func heartbeatCheck(last, completed, now time.Time) VerifyCheck {
	switch {
	case !last.IsZero() && last.After(now.Add(time.Minute)):
		return VerifyCheck{State: "failed", Detail: "the newest heartbeat is in the future"}
	case !last.IsZero() && now.Sub(last) <= monitoringHeartbeatFresh:
		return VerifyCheck{State: "verified", Detail: "the host's newest heartbeat is from " + last.UTC().Format(time.RFC3339)}
	case now.Sub(completed) < monitoringHeartbeatFresh:
		return VerifyCheck{State: "pending", Detail: "no recent heartbeat yet; the host publishes one every five minutes"}
	case last.IsZero():
		return VerifyCheck{State: "failed", Detail: "the host has published no heartbeat"}
	}
	return VerifyCheck{State: "failed", Detail: "the newest heartbeat is from " + last.UTC().Format(time.RFC3339)}
}

// alertPoliciesCheck requires exactly the recorded managed policies, each
// enabled.
func alertPoliciesCheck(recorded []string, listed []map[string]any) VerifyCheck {
	var names []string
	for _, p := range listed {
		name, _ := p["name"].(string)
		if enabled, ok := p["enabled"].(bool); ok && !enabled {
			return VerifyCheck{State: "failed", Detail: "alert policy " + name + " is disabled"}
		}
		names = append(names, name)
	}
	want := append([]string(nil), recorded...)
	slices.Sort(names)
	slices.Sort(want)
	if len(want) == 0 || !slices.Equal(names, want) {
		return VerifyCheck{State: "failed", Detail: "the managed alert policies differ from the ones apply installed"}
	}
	return VerifyCheck{State: "verified", Detail: "every installed alert policy is present and enabled"}
}
