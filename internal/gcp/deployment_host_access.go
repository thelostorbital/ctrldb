// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"time"
)

type deploymentHostAccessStage struct {
	target                    sdkHostAccessTarget
	preparation, response     []byte
	roleRequest               provision.HostReadRoleBody
	role                      IAMRoleObservation
	roleJSON                  []byte
	priorPolicy, wantedPolicy iamPolicy
	binding                   provision.HostReadBindingBody
	// executable is the reviewed ctrldb-bootstrap the VM fetches; object is
	// its prepared upload target.
	executable []byte
	object     bootstrapObjectTarget
}

func (r *approvedDeploymentPrerequisites) createHostAccess(ctx context.Context, executable []byte) (response []byte, err error) {
	if r == nil || r.provider == nil || ctx == nil || ctx.Err() != nil || len(r.Instance.JSON()) == 0 || len(executable) == 0 {
		return nil, errHostAccess
	}
	p := r.provider
	p.mu.Lock()
	if p.hostAccess != nil || p.failed || p.phase != "instance-verified" {
		p.mu.Unlock()
		return nil, errHostAccess
	}
	p.hostAccess = &deploymentHostAccessStage{executable: bytes.Clone(executable)}
	p.hostVM = r.Instance
	p.mu.Unlock()
	defer func() {
		if err != nil {
			_ = p.owner.manager.Stop(context.Background())
			err = fmt.Errorf("%w; %s", err, p.stage)
		}
	}()
	g := p.owner.storage.gate
	o := control.DeploymentRouterOptions{Owner: p.owner.binding, Approval: g.approval, Provider: p, Directory: g.journal.directory, Clock: g.read.clock}
	r.BootstrapObject, response, err = control.UploadDeploymentBootstrapExecutable(ctx, o, r.Instance)
	if err == nil {
		r.HostReadRole, response, err = control.CreateDeploymentHostReadRole(ctx, o, r.BootstrapObject)
	}
	if err == nil {
		r.HostReadBinding, response, err = control.GrantDeploymentHostReads(ctx, o, r.HostReadRole)
	}
	return response, err
}
func (p *approvedPrivateNetwork) matchesHostAccess(r provision.ResourceCreationRequest) bool {
	requests, err := p.plan.HostAccessRequests(p.owner.store.read.clock().UTC())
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
func (p *approvedPrivateNetwork) hostAccessDependenciesUncached(ctx context.Context) ([]byte, error) {
	if len(p.hostVM.JSON()) == 0 {
		return nil, errHostAccess
	}
	observed, err := p.owner.store.read.observeSubmittedInstance(ctx, p.instanceSubmission, p.instanceRequest)
	if err != nil || !bytes.Equal(observed.instance, p.instanceObservation.instance) || !bytes.Equal(observed.operation, p.instanceObservation.operation) {
		return nil, errHostAccess
	}
	dependencies, err := p.instanceDependencies(ctx, &p.instanceSubmission)
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct{ Instance, Dependencies json.RawMessage }{observed.instance, dependencies})
}
func (p *approvedPrivateNetwork) PrepareHostAccess(ctx context.Context, scope control.DeploymentOwnershipScope, r provision.ResourceCreationRequest, id string, e control.OwnershipEvidence, parents control.DeploymentPrivateNetworkEvidence) (raw []byte, until time.Time, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	expected := "bootstrap-object-verified"
	if r.ResourceID == "host-read-binding" {
		expected = "host-read-role-verified"
	}
	if p.hostAccess == nil || p.phase != expected || !p.matchesHostAccess(r) || !bytes.Equal(parents.JSON(), p.routerParents.JSON()) {
		return nil, time.Time{}, errHostAccess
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
	c := p.owner.store.read
	common, err := c.readSDKIdentity(ctx, commandContext{account: scope.Account, project: scope.Project, zone: p.instanceTarget.Zone})
	if err != nil || common.projectNumber != p.owner.storage.gate.guard.ProjectNumber {
		return nil, time.Time{}, errHostAccess
	}
	reader, err := c.prepareBackupAccessReader(ctx, common)
	if err != nil {
		return nil, time.Time{}, err
	}
	permission := "iam.roles.create"
	if r.ResourceID == "host-read-binding" {
		permission = "resourcemanager.projects.setIamPolicy"
	}
	probe := backupAccessProbe{Probe: IAMProbe{StepID: r.ResourceID, Principal: scope.Account, Permission: permission, FullResourceName: "//cloudresourcemanager.googleapis.com/projects/" + scope.Project, ResourceName: "projects/" + scope.Project, ResourceType: "cloudresourcemanager.googleapis.com/Project", ResourceService: "cloudresourcemanager.googleapis.com"}, Expectation: backupAccessGranted}
	var decisions []byte
	target := sdkHostAccessTarget{Account: scope.Account, Project: scope.Project, Kind: r.ResourceID, RequestID: id, Body: bytes.Clone(r.Body)}
	for pass := 0; pass < 2; pass++ {
		d, readErr := reader.readDecision(ctx, probe)
		if readErr != nil {
			return nil, time.Time{}, readErr
		}
		encoded, _ := json.Marshal(d)
		if pass > 0 && !bytes.Equal(decisions, encoded) {
			return nil, time.Time{}, errHostAccess
		}
		decisions = encoded
		if r.ResourceID == "host-read-role" {
			err = p.prepareHostRole(ctx, common, p.hostAccess, r)
		} else {
			err = p.prepareHostBinding(ctx, common, r, pass, &target)
		}
		if err != nil {
			return nil, time.Time{}, err
		}
	}
	after, err := p.hostAccessDependencies(ctx)
	if err != nil || !bytes.Equal(before, after) || !target.valid() || ctx.Err() != nil || !c.clock().UTC().Before(until) {
		return nil, time.Time{}, errHostAccess
	}
	raw, err = json.Marshal(struct {
		Schema                   string
		Target                   sdkHostAccessTarget
		Dependencies, Permission json.RawMessage
		ValidUntil               time.Time
	}{"DeploymentHostAccessPreparationV1", target, after, decisions, until})
	if err == nil {
		p.hostAccess.target = target
		p.hostAccess.preparation = bytes.Clone(raw)
		p.phase = r.ResourceID + "-prepared"
	}
	return raw, until, err
}
func (p *approvedPrivateNetwork) InsertHostAccess(ctx context.Context, r provision.ResourceCreationRequest, id string, preparation []byte) (raw []byte, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	s := p.hostAccess
	if s == nil || p.failed || p.phase != r.ResourceID+"-prepared" || id != s.target.RequestID || !bytes.Equal(preparation, s.preparation) || !p.matchesHostAccess(r) || !p.current(ctx) || len(p.hostVM.JSON()) == 0 {
		return nil, errHostAccess
	}
	if r.ResourceID == "host-read-binding" {
		common := commandContext{account: s.target.Account, project: s.target.Project, zone: p.instanceTarget.Zone}
		if _, err = p.readOriginalHostRole(ctx, common, s); err != nil {
			return nil, err
		}
		if ctx.Err() != nil || !p.owner.store.read.clock().UTC().Before(p.until) {
			return nil, errHostAccess
		}
	}
	p.phase, p.stage = r.ResourceID+"-sent", r.ResourceID+" single dispatch"
	raw, err = p.owner.store.read.googleIdentity.insertHostAccess(ctx, s.target)
	s.response = bytes.Clone(raw)
	return raw, err
}
func (p *approvedPrivateNetwork) VerifyHostAccess(ctx context.Context, r provision.ResourceCreationRequest, id string, preparation, response []byte, sent, received time.Time) (raw []byte, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	s := p.hostAccess
	c := p.owner.store.read
	if s == nil || p.failed || p.phase != r.ResourceID+"-sent" || id != s.target.RequestID || !bytes.Equal(preparation, s.preparation) || !bytes.Equal(response, s.response) || !p.matchesHostAccess(r) || received.Before(sent) {
		return nil, errHostAccess
	}
	common, err := c.readSDKIdentity(ctx, commandContext{account: s.target.Account, project: s.target.Project, zone: p.instanceTarget.Zone})
	if err != nil || common.projectNumber != p.owner.storage.gate.guard.ProjectNumber {
		return nil, errHostAccess
	}
	p.stage = r.ResourceID + " original response and independent readback"
	var observed []byte
	if r.ResourceID == "host-read-role" {
		observed, err = p.verifyHostRole(ctx, common, s, response)
	} else {
		observed, err = p.verifyHostBinding(ctx, common, response, s)
	}
	if err != nil {
		return bytes.Clone(observed), err
	}
	dependencies, err := p.hostAccessDependencies(ctx)
	if err != nil || ctx.Err() != nil || !c.clock().UTC().Before(p.until) {
		return bytes.Clone(observed), errHostAccess
	}
	raw, err = json.Marshal(struct {
		Schema, RequestID    string
		Result, Dependencies json.RawMessage
		ObservedAt           time.Time
	}{"DeploymentHostAccessVerifiedV1", id, observed, dependencies, c.clock().UTC()})
	if err == nil {
		p.phase, p.stage = r.ResourceID+"-verified", r.ResourceID+" durable completion"
	}
	return raw, err
}
