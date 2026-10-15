// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// Revalidation refreshes evidence for this one installation attempt without
// extending operator consent, its outer deadline, or permitting another sign or
// install dispatch. IAP and SSH also enforce their current provider authorization.
func (s *deploymentHostInstaller) revalidate(ctx context.Context) error {
	_, err := s.revalidateUntil(ctx)
	return err
}

// revalidateUntil also returns the earliest expiry of the evidence it recorded.
func (s *deploymentHostInstaller) revalidateUntil(ctx context.Context) (time.Time, error) {
	if s == nil || s.env == nil {
		return time.Time{}, errDeploymentHostInstallation
	}
	until, err := s.env.stageRevalidate(ctx, s)
	if err != nil {
		return time.Time{}, err
	}
	if s.request.SSH.Signer != nil {
		target, err := s.env.stageControlRead(s)
		actual := s.request.SSH.ControlRead
		if err != nil || (target == nil) != (actual == nil) || (target != nil && *target != *actual) {
			return time.Time{}, errDeploymentHostInstallation
		}
	}
	return until, nil
}

// revalidateHostStage is the deployment's full original-custody revalidation
// of one host stage call.
func (p *approvedPrivateNetwork) revalidateHostStage(ctx context.Context, s *deploymentHostInstaller) (_ time.Time, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	kind := "host-installation"
	validStage := p.hostInstaller == s && p.phase == "host-read-binding-verified"
	if p.hostVolume != nil && p.hostVolume.access == s {
		kind = "host-volume"
		validStage = p.phase == "host-installed" && p.hostVolume.priorUnchanged()
	}
	if p.hostRuntime != nil && p.hostRuntime.access == s {
		kind = "host-runtime"
		validStage = p.phase == "host-volume-verified" && p.hostRuntime.priorUnchanged()
	}
	if p.hostEnrollment != nil && p.hostEnrollment.access == s {
		kind = "host-enrollment"
		validStage = p.phase == "host-metrics-verified" && p.hostEnrollment.priorUnchanged()
	}
	limit := uint32(8)
	if p.hostSession != nil && p.hostSession.access == s {
		// A session refreshes provider evidence at most every few minutes for its
		// bounded lifetime, rather than a few times within one short stage.
		kind, limit = "host-session", 128
		validStage = p.phase == "host-enrolled" && p.hostSession.priorUnchanged()
	}
	if p.failed || !validStage || ctx == nil || ctx.Err() != nil || s.journal == nil || !s.journal.unchanged() {
		return time.Time{}, errDeploymentHostInstallation
	}
	c := p.owner.store.read
	inputs, err := p.plan.HostBootstrap(c.clock().UTC())
	if err != nil || inputs != s.inputs || !c.clock().UTC().Before(s.deadline) {
		return time.Time{}, errDeploymentHostInstallation
	}
	evidence, err := p.owner.binding.Observe(ctx)
	if err != nil {
		return time.Time{}, err
	}
	if s.revalidations >= limit {
		return time.Time{}, errDeploymentHostInstallation
	}
	s.revalidations++
	stage := fmt.Sprintf("%s-%d", kind, s.revalidations)
	until, err := p.admitResource(ctx, p.owner.storage.gate.approval.Scope(), stage, s.requestID, s.inputs, evidence)
	if err != nil {
		return time.Time{}, err
	}
	if s.deadline.Before(until) {
		until = s.deadline
	}
	p.until = until
	before, err := p.hostAccessDependencies(ctx)
	if err != nil {
		return time.Time{}, err
	}
	common, _, err := c.readSDKIdentity(ctx, p.owner.store.runtime, commandContext{account: s.inputs.Account, project: s.inputs.Project, zone: s.inputs.Zone})
	if err != nil || common.projectNumber != p.owner.storage.gate.guard.ProjectNumber {
		return time.Time{}, errDeploymentHostInstallation
	}
	policy := p.hostAccess
	if p.metricsPolicyVerified {
		policy = p.hostMetrics
	}
	grant, err := p.verifyHostBinding(ctx, common, policy.response, policy)
	if err != nil {
		return time.Time{}, err
	}
	reader, err := c.prepareBackupAccessReader(ctx, common)
	if err != nil {
		return time.Time{}, err
	}
	var probes []backupAccessProbe
	vm := "projects/" + s.inputs.Project + "/zones/" + s.inputs.Zone + "/instances/" + s.inputs.Instance
	for _, permission := range []string{"compute.instances.osAdminLogin", "compute.instances.getSerialPortOutput"} {
		probes = append(probes, backupAccessProbe{Probe: IAMProbe{StepID: kind, Principal: s.inputs.Account, Permission: permission, FullResourceName: "//compute.googleapis.com/" + vm, ResourceName: vm, ResourceType: "compute.googleapis.com/Instance", ResourceService: "compute.googleapis.com"}, Expectation: backupAccessGranted})
	}
	sa := "projects/" + s.inputs.Project + "/serviceAccounts/" + s.inputs.ServiceAccount
	probes = append(probes, backupAccessProbe{Probe: IAMProbe{StepID: kind, Principal: s.inputs.Account, Permission: "iam.serviceAccounts.actAs", FullResourceName: "//iam.googleapis.com/" + sa, ResourceName: sa, ResourceType: "iam.googleapis.com/ServiceAccount", ResourceService: "iam.googleapis.com"}, Expectation: backupAccessGranted})
	var previous []byte
	for pass := 0; pass < 2; pass++ {
		decisions, err := reader.readDecisions(ctx, probes)
		if err != nil {
			return time.Time{}, err
		}
		raw, _ := json.Marshal(decisions)
		if pass > 0 && !bytes.Equal(previous, raw) {
			return time.Time{}, errDeploymentHostInstallation
		}
		previous = raw
	}
	after, err := p.hostAccessDependencies(ctx)
	if err != nil || !bytes.Equal(before, after) || !s.journal.unchanged() || !p.current(ctx) {
		return time.Time{}, errDeploymentHostInstallation
	}
	if err := s.journal.write(stage, struct {
		Schema                                      string
		Dependencies, Grant, Permissions, Ownership json.RawMessage
		ValidUntil                                  time.Time
	}{"DeploymentHostPreparationAdmissionV1", after, grant, previous, evidence.JSON(), until}); err != nil {
		return time.Time{}, err
	}
	if ctx.Err() != nil || !c.clock().UTC().Before(until) {
		return time.Time{}, errDeploymentHostInstallation
	}
	return until, nil
}
