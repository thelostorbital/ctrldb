// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

var errHostMetrics = errors.New("host metric-writer grant incomplete; preserve original records and investigate")

// createHostMetrics grants the host identity only monitoring.timeSeries.create
// after protected storage completed under the same continuous owner.
func (r *approvedDeploymentPrerequisites) createHostMetrics(ctx context.Context) (response []byte, err error) {
	if r == nil || r.provider == nil || ctx == nil || ctx.Err() != nil || len(r.BackupStorage.JSON()) == 0 {
		return nil, errHostMetrics
	}
	p := r.provider
	p.mu.Lock()
	if p.hostMetrics != nil || p.failed || p.phase != "backup-storage-verified" || p.backup == nil {
		p.mu.Unlock()
		return nil, errHostMetrics
	}
	p.hostMetrics = &deploymentHostAccessStage{}
	p.mu.Unlock()
	defer func() {
		if err != nil {
			p.mu.Lock()
			p.failed = true
			stage := p.stage
			p.mu.Unlock()
			_ = p.owner.manager.Stop(context.Background())
			err = fmt.Errorf("%w; %s", err, stage)
		}
	}()
	g := p.owner.storage.gate
	o := control.DeploymentRouterOptions{Owner: p.owner.binding, Approval: g.approval, Provider: p, Directory: g.journal.directory, Clock: g.read.clock}
	r.HostMetrics, response, err = control.CreateDeploymentHostMetrics(ctx, o, r.BackupStorage)
	if err != nil {
		return response, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failed || p.phase != "host-metrics-binding-verified" || len(r.HostMetrics.JSON()) == 0 {
		return response, errHostMetrics
	}
	p.phase = "host-metrics-verified"
	return response, nil
}

func (p *approvedPrivateNetwork) matchesHostMetrics(r provision.ResourceCreationRequest) bool {
	requests, err := p.plan.HostMetricsRequests(p.owner.store.read.clock().UTC())
	if err != nil {
		return false
	}
	for _, want := range requests {
		if want.ResourceID == r.ResourceID {
			a, _ := json.Marshal(want)
			b, _ := json.Marshal(r)
			return bytes.Equal(a, b)
		}
	}
	return false
}

// hostMetricsMergedPolicy adds exactly one unconditional binding of the new
// metric-writer role. Any existing binding of the role or member is refused.
func hostMetricsMergedPolicy(project string, raw, binding []byte) (iamPolicy, iamPolicy, error) {
	var b provision.HostMetricsBindingBody
	if decodeProviderJSON(binding, &b, false) != nil {
		return iamPolicy{}, iamPolicy{}, errHostMetrics
	}
	canonical, _ := json.Marshal(b)
	if !bytes.Equal(canonical, binding) || len(b.Members) != 1 || !strings.HasPrefix(b.Members[0], "serviceAccount:") || !strings.HasSuffix(b.Members[0], "@"+project+".iam.gserviceaccount.com") || !iamMemberValuePattern.MatchString(b.Members[0]) || !strings.HasPrefix(b.Role, "projects/"+project+"/roles/ctrldbHostMetrics_") || !iamRoleNamePattern.MatchString(b.Role) {
		return iamPolicy{}, iamPolicy{}, errHostMetrics
	}
	spec := IAMBindingSpec{Target: IAMBindingTargetProject, Project: project, Resource: project, Role: b.Role, Member: b.Members[0]}
	before, err := iamParsePolicy(raw)
	if err != nil {
		return iamPolicy{}, iamPolicy{}, err
	}
	for _, existing := range before.Bindings {
		if existing.Role == spec.Role {
			return iamPolicy{}, iamPolicy{}, errHostMetrics
		}
	}
	wanted, added := iamPolicyWithBindings(before, []IAMBindingSpec{spec})
	if len(added) != 1 {
		return iamPolicy{}, iamPolicy{}, errHostMetrics
	}
	// The project already carries the conditional host-read binding.
	wanted.Version = 3
	return before, wanted, nil
}

func validHostMetricsRole(b provision.HostReadRoleBody) bool {
	return iamRoleIDPattern.MatchString(b.RoleID) && strings.HasPrefix(b.RoleID, "ctrldbHostMetrics_") && b.Role.Title == "CtrlDB host health metrics writer" && provisionedNetworkDescription.MatchString(b.Role.Description) && b.Role.Stage == "GA" && slices.Equal(b.Role.IncludedPermissions, []string{"monitoring.timeSeries.create"})
}

func (p *approvedPrivateNetwork) PrepareHostMetrics(ctx context.Context, scope control.DeploymentOwnershipScope, r provision.ResourceCreationRequest, id string, e control.OwnershipEvidence, parents control.DeploymentPrivateNetworkEvidence) (raw []byte, until time.Time, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	s := p.hostMetrics
	expected := "backup-storage-verified"
	if r.ResourceID == "host-metrics-binding" {
		expected = "host-metrics-role-verified"
	}
	p.stage = r.ResourceID + " reviewed request, phase and parents"
	if s == nil || p.phase != expected || !p.matchesHostMetrics(r) || !bytes.Equal(parents.JSON(), p.routerParents.JSON()) {
		return nil, time.Time{}, errHostMetrics
	}
	until, err = p.admitResource(ctx, scope, r.ResourceID, id, r, e)
	if err != nil {
		return nil, time.Time{}, err
	}
	p.until = until
	p.stage = r.ResourceID + " original VM dependencies"
	before, err := p.hostAccessDependencies(ctx)
	if err != nil {
		return nil, time.Time{}, err
	}
	p.stage = r.ResourceID + " SDK identity"
	c := p.owner.store.read
	common, _, err := c.readSDKIdentity(ctx, p.owner.store.runtime, commandContext{account: scope.Account, project: scope.Project, zone: p.instanceTarget.Zone})
	if err != nil || common.projectNumber != p.owner.storage.gate.guard.ProjectNumber {
		return nil, time.Time{}, errHostMetrics
	}
	reader, err := c.prepareBackupAccessReader(ctx, common)
	if err != nil {
		return nil, time.Time{}, err
	}
	permission := "iam.roles.create"
	if r.ResourceID == "host-metrics-binding" {
		permission = "resourcemanager.projects.setIamPolicy"
	}
	probe := backupAccessProbe{Probe: IAMProbe{StepID: r.ResourceID, Principal: scope.Account, Permission: permission, FullResourceName: "//cloudresourcemanager.googleapis.com/projects/" + scope.Project, ResourceName: "projects/" + scope.Project, ResourceType: "cloudresourcemanager.googleapis.com/Project", ResourceService: "cloudresourcemanager.googleapis.com"}, Expectation: backupAccessGranted}
	var decisions []byte
	target := sdkHostAccessTarget{Account: scope.Account, Project: scope.Project, Kind: r.ResourceID, RequestID: id, Body: bytes.Clone(r.Body)}
	for pass := 0; pass < 2; pass++ {
		p.stage = r.ResourceID + " permission probe"
		d, readErr := reader.readDecision(ctx, probe)
		if readErr != nil {
			return nil, time.Time{}, readErr
		}
		encoded, _ := json.Marshal(d)
		if pass > 0 && !bytes.Equal(decisions, encoded) {
			return nil, time.Time{}, errHostMetrics
		}
		decisions = encoded
		p.stage = r.ResourceID + " absence and dispatch body"
		if r.ResourceID == "host-metrics-role" {
			if decodeProviderJSON(r.Body, &s.roleRequest, false) != nil || !validHostMetricsRole(s.roleRequest) {
				return nil, time.Time{}, errHostMetrics
			}
			err = p.prepareHostRole(ctx, common, s, r)
		} else {
			err = p.prepareMetricsBinding(ctx, common, r, pass, &target)
		}
		if err != nil {
			return nil, time.Time{}, err
		}
	}
	p.stage = r.ResourceID + " dependencies after preparation"
	after, err := p.hostAccessDependencies(ctx)
	if err != nil || !bytes.Equal(before, after) || !target.valid() || ctx.Err() != nil || !c.clock().UTC().Before(until) {
		return nil, time.Time{}, errHostMetrics
	}
	raw, err = json.Marshal(struct {
		Schema                   string
		Target                   sdkHostAccessTarget
		Dependencies, Permission json.RawMessage
		ValidUntil               time.Time
	}{"DeploymentHostMetricsPreparationV1", target, after, decisions, until})
	if err == nil {
		s.target, s.preparation, s.response = target, bytes.Clone(raw), nil
		p.phase = r.ResourceID + "-prepared"
	}
	return raw, until, err
}

func (p *approvedPrivateNetwork) prepareMetricsBinding(ctx context.Context, common commandContext, r provision.ResourceCreationRequest, pass int, target *sdkHostAccessTarget) error {
	s := p.hostMetrics
	if _, err := p.readOriginalHostRole(ctx, common, s); err != nil {
		return err
	}
	raw, err := p.owner.store.read.readFreshProjectBindingDocument(ctx, common)
	if err != nil {
		return err
	}
	before, wanted, err := hostMetricsMergedPolicy(common.project, raw, r.Body)
	if err != nil {
		return err
	}
	if pass > 0 && (before.Etag != s.priorPolicy.Etag || before.Version != s.priorPolicy.Version || !iamEqualPolicyBindings(before, s.priorPolicy)) {
		return errHostMetrics
	}
	// The metric grant continues exactly the verified host-read policy; any
	// other project IAM change since then stops the apply.
	granted, err := iamParseProjectPolicyResponse(p.hostAccess.response)
	if err != nil || before.Etag != granted.Etag || before.Version != granted.Version || !iamEqualPolicyBindings(before, granted) {
		return errHostMetrics
	}
	s.priorPolicy, s.wantedPolicy = before, wanted
	var binding provision.HostMetricsBindingBody
	if json.Unmarshal(r.Body, &binding) != nil || binding.Role != s.role.Name {
		return errHostMetrics
	}
	target.Body, err = iamRenderPolicyDocument(wanted)
	target.PriorPolicy = bytes.Clone(raw)
	target.Binding = bytes.Clone(r.Body)
	return err
}

func (p *approvedPrivateNetwork) InsertHostMetrics(ctx context.Context, r provision.ResourceCreationRequest, id string, preparation []byte) (raw []byte, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	s := p.hostMetrics
	if s == nil || p.failed || p.phase != r.ResourceID+"-prepared" || id != s.target.RequestID || !bytes.Equal(preparation, s.preparation) || !p.matchesHostMetrics(r) || !p.current(ctx) {
		return nil, errHostMetrics
	}
	if r.ResourceID == "host-metrics-binding" {
		common := commandContext{account: s.target.Account, project: s.target.Project, zone: p.instanceTarget.Zone}
		if _, err = p.readOriginalHostRole(ctx, common, s); err != nil {
			return nil, err
		}
		if ctx.Err() != nil || !p.owner.store.read.clock().UTC().Before(p.until) {
			return nil, errHostMetrics
		}
	}
	p.phase, p.stage = r.ResourceID+"-sent", r.ResourceID+" single dispatch"
	if c := p.owner.store.read; c.googleIdentity != nil {
		raw, err = c.googleIdentity.insertHostAccess(ctx, s.target)
	} else {
		raw, err = c.boundary.insertHostAccess(ctx, p.owner.store.runtime, s.target)
	}
	s.response = bytes.Clone(raw)
	return raw, err
}

func (p *approvedPrivateNetwork) VerifyHostMetrics(ctx context.Context, r provision.ResourceCreationRequest, id string, preparation, response []byte, sent, received time.Time) (raw []byte, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	s := p.hostMetrics
	c := p.owner.store.read
	if s == nil || p.failed || p.phase != r.ResourceID+"-sent" || id != s.target.RequestID || !bytes.Equal(preparation, s.preparation) || !bytes.Equal(response, s.response) || !p.matchesHostMetrics(r) || received.Before(sent) {
		return nil, errHostMetrics
	}
	common, _, err := c.readSDKIdentity(ctx, p.owner.store.runtime, commandContext{account: s.target.Account, project: s.target.Project, zone: p.instanceTarget.Zone})
	if err != nil || common.projectNumber != p.owner.storage.gate.guard.ProjectNumber {
		return nil, errHostMetrics
	}
	p.stage = r.ResourceID + " original response and independent readback"
	var observed []byte
	if r.ResourceID == "host-metrics-role" {
		observed, err = p.verifyHostRole(ctx, common, s, response)
	} else {
		observed, err = p.verifyMetricsBinding(ctx, common, response)
	}
	if err != nil {
		return bytes.Clone(observed), err
	}
	dependencies, err := p.hostAccessDependencies(ctx)
	if err != nil || ctx.Err() != nil || !c.clock().UTC().Before(p.until) {
		return bytes.Clone(observed), errHostMetrics
	}
	raw, err = json.Marshal(struct {
		Schema, RequestID    string
		Result, Dependencies json.RawMessage
		ObservedAt           time.Time
	}{"DeploymentHostMetricsVerifiedV1", id, observed, dependencies, c.clock().UTC()})
	if err == nil {
		p.phase, p.stage = r.ResourceID+"-verified", r.ResourceID+" durable completion"
		// Later host-gate revalidations compare against this verified policy.
		p.metricsPolicyVerified = r.ResourceID == "host-metrics-binding"
	}
	return raw, err
}

// verifyMetricsBinding checks the original response, two policy readbacks and
// that the host identity can now write time series in the project.
func (p *approvedPrivateNetwork) verifyMetricsBinding(ctx context.Context, common commandContext, response []byte) ([]byte, error) {
	s := p.hostMetrics
	result, err := iamParseProjectPolicyResponse(response)
	if err != nil || result.Etag == s.priorPolicy.Etag || result.Version != 3 || !iamEqualPolicyBindings(result, s.wantedPolicy) {
		return nil, errHostMetrics
	}
	canonical, err := iamRenderPolicyDocument(result)
	if err != nil {
		return nil, err
	}
	for pass := 0; pass < 2; pass++ {
		if _, err := p.readOriginalHostRole(ctx, common, s); err != nil {
			return canonical, err
		}
		raw, err := p.owner.store.read.readFreshProjectBindingDocument(ctx, common)
		if err != nil {
			return canonical, err
		}
		readback, err := iamParsePolicy(raw)
		if err != nil || readback.Etag != result.Etag || readback.Version != result.Version || !iamEqualPolicyBindings(readback, result) {
			return canonical, errHostMetrics
		}
	}
	reader, err := p.owner.store.read.prepareBackupAccessReader(ctx, common)
	if err != nil {
		return canonical, err
	}
	var binding provision.HostMetricsBindingBody
	if json.Unmarshal(s.target.Binding, &binding) != nil || len(binding.Members) != 1 {
		return canonical, errHostMetrics
	}
	principal := strings.TrimPrefix(binding.Members[0], "serviceAccount:")
	probe := backupAccessProbe{Probe: IAMProbe{StepID: "host-metrics-binding", Principal: principal, Permission: "monitoring.timeSeries.create", FullResourceName: "//cloudresourcemanager.googleapis.com/projects/" + common.project, ResourceName: "projects/" + common.project, ResourceType: "cloudresourcemanager.googleapis.com/Project", ResourceService: "cloudresourcemanager.googleapis.com"}, Expectation: backupAccessGranted}
	var previous []byte
	for pass := 0; pass < 2; pass++ {
		d, err := reader.readDecision(ctx, probe)
		if err != nil {
			return canonical, err
		}
		raw, _ := json.Marshal(d)
		if pass > 0 && !bytes.Equal(raw, previous) {
			return canonical, errHostMetrics
		}
		previous = raw
	}
	return json.Marshal(struct{ Policy, Permission json.RawMessage }{canonical, previous})
}
