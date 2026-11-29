// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func (r *approvedDeploymentPrerequisites) createInstance(ctx context.Context) (response []byte, err error) {
	if ctx == nil || ctx.Err() != nil || r == nil || r.provider == nil || len(r.DataDisk.JSON()) == 0 {
		return nil, errInstanceInsert
	}
	p := r.provider
	p.mu.Lock()
	if p.instanceStarted || p.failed || p.phase != "data-disk-verified" {
		p.mu.Unlock()
		return nil, errInstanceInsert
	}
	p.instanceStarted, p.instanceDisks = true, r.DataDisk
	p.mu.Unlock()
	defer func() {
		if err != nil {
			_ = p.owner.manager.Stop(context.Background())
			err = fmt.Errorf("%w; %s", err, p.stage)
		}
	}()
	g := p.owner.storage.gate
	r.Instance, response, err = control.CreateDeploymentInstance(ctx, control.DeploymentRouterOptions{Owner: p.owner.binding, Approval: g.approval, Provider: p, Directory: g.journal.directory, Clock: g.read.clock}, r.DataDisk)
	return response, err
}

func (p *approvedPrivateNetwork) matchesInstance(r provision.ResourceCreationRequest, at time.Time) bool {
	want, err := p.plan.InstanceRequest(at)
	if err != nil {
		return false
	}
	a, _ := json.Marshal(want.ResourceRequest())
	b, _ := json.Marshal(r)
	return bytes.Equal(a, b)
}

func (p *approvedPrivateNetwork) PrepareInstance(ctx context.Context, scope control.DeploymentOwnershipScope, r provision.ResourceCreationRequest, id string, e control.OwnershipEvidence, parents control.DeploymentPrivateNetworkEvidence) (raw []byte, until time.Time, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	c := p.owner.store.read
	if p.phase != "data-disk-verified" || !p.matchesInstance(r, c.clock().UTC()) || len(p.instanceDisks.JSON()) == 0 || !bytes.Equal(parents.JSON(), p.routerParents.JSON()) {
		return nil, time.Time{}, errInstanceInsert
	}
	until, err = p.admitResource(ctx, scope, "instance", id, r, e)
	if err != nil {
		return nil, time.Time{}, err
	}
	p.until = until
	request, err := p.plan.InstanceRequest(c.clock().UTC())
	if err != nil {
		return nil, time.Time{}, err
	}
	target := sdkInstanceInsertTarget{Account: scope.Account, Project: scope.Project, Zone: r.Zone, RequestID: id, Body: bytes.Clone(r.Body), NetworkID: p.parent.networkID, SubnetID: p.primary.submission.subnetID, BootDiskID: p.disks["boot-disk"].submission.diskID, DataDiskID: p.disks["data-disk"].submission.diskID}
	if !target.valid() || !p.instanceRequestMatchesOriginals(request) {
		return nil, time.Time{}, errInstanceInsert
	}
	p.instanceTarget, p.instanceRequest = target, request
	p.stage = "VM original unused dependencies"
	before, err := p.instanceDependencies(ctx, nil)
	if err != nil {
		return nil, time.Time{}, err
	}
	common, _, err := c.readSDKIdentity(ctx, p.owner.store.runtime, commandContext{account: scope.Account, project: scope.Project, zone: r.Zone})
	if err != nil || common.projectNumber != p.owner.storage.gate.guard.ProjectNumber {
		return nil, time.Time{}, errInstanceInsert
	}
	reader, err := c.prepareBackupAccessReader(ctx, common)
	if err != nil {
		return nil, time.Time{}, err
	}
	probes, err := p.instancePermissionProbes(scope.Account, request)
	if err != nil {
		return nil, time.Time{}, err
	}
	var permissions []byte
	for pass := 0; pass < 2; pass++ {
		p.stage = "VM absence and current permissions"
		if err = p.instanceAbsent(ctx, common); err != nil {
			return nil, time.Time{}, err
		}
		decisions, readErr := reader.readDecisions(ctx, probes)
		if readErr != nil {
			return nil, time.Time{}, readErr
		}
		encoded, _ := json.Marshal(decisions)
		if pass > 0 && !bytes.Equal(encoded, permissions) {
			return nil, time.Time{}, errInstanceInsert
		}
		permissions = encoded
	}
	after, err := p.instanceDependencies(ctx, nil)
	if err != nil || !bytes.Equal(before, after) || !c.clock().UTC().Before(until) || ctx.Err() != nil {
		return nil, time.Time{}, errInstanceInsert
	}
	// Refresh custody before starting the short metadata window. Otherwise the
	// final dispatch gate may wait for a full custody refresh and consume that
	// window before it can submit the VM. Dispatch still rechecks live ownership,
	// custody and the original preparation deadline.
	p.stage = "VM custody before boot metadata"
	if err = p.owner.store.preparePolicyCustody(ctx); err != nil {
		return nil, time.Time{}, err
	}
	// Inherited boot metadata has a one-minute lifetime. Observe it after the
	// slower dependency and permission reads so those cannot consume that
	// window. The controller still refuses expiry during final ownership
	// observation or before dispatch; no evidence lifetime is extended.
	p.stage = "VM reviewed boot metadata"
	metadata, err := c.RevalidatePlannedBootMetadata(ctx, p.plan)
	if err != nil {
		return nil, time.Time{}, err
	}
	if metadata.validUntil.Before(until) {
		until = metadata.validUntil
		p.until = until
	}
	if !metadata.FreshFor(p.plan, c.clock().UTC()) || !c.clock().UTC().Before(until) || ctx.Err() != nil {
		return nil, time.Time{}, errInstanceInsert
	}
	raw, err = json.Marshal(struct {
		Schema                                  string
		Target                                  sdkInstanceInsertTarget
		Dependencies, Permissions, BootMetadata json.RawMessage
		ValidUntil                              time.Time
	}{"DeploymentInstancePreparationV1", target, after, permissions, metadata.JSON(), until})
	if err == nil {
		p.instancePreparation = bytes.Clone(raw)
		p.phase = "instance-prepared"
	}
	return raw, until, err
}

func (p *approvedPrivateNetwork) InsertInstance(ctx context.Context, r provision.ResourceCreationRequest, id string, preparation []byte) (raw []byte, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	if p.failed || p.phase != "instance-prepared" || id != p.instanceTarget.RequestID || !bytes.Equal(preparation, p.instancePreparation) || !p.matchesInstance(r, p.owner.store.read.clock().UTC()) || len(p.instanceDisks.JSON()) == 0 || !p.current(ctx) {
		return nil, errInstanceInsert
	}
	p.phase, p.stage = "instance-sent", "VM insert"
	if c := p.owner.store.read; c.googleIdentity != nil {
		raw, err = c.googleIdentity.insertInstance(ctx, p.instanceTarget)
		if err != nil {
			err = errInstanceInsert
		}
	} else {
		raw, err = c.boundary.insertProvisionedInstance(ctx, p.owner.store.runtime, p.instanceTarget)
	}
	p.instanceResponse = bytes.Clone(raw)
	return raw, err
}

func (p *approvedPrivateNetwork) VerifyInstance(ctx context.Context, r provision.ResourceCreationRequest, id string, preparation, response []byte, sent, received time.Time) (raw []byte, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	c := p.owner.store.read
	if p.failed || p.phase != "instance-sent" || id != p.instanceTarget.RequestID || !bytes.Equal(preparation, p.instancePreparation) || !bytes.Equal(response, p.instanceResponse) || !p.matchesInstance(r, c.clock().UTC()) || len(p.instanceDisks.JSON()) == 0 {
		return nil, errInstanceInsert
	}
	s, err := parseInstanceSubmission(response, p.instanceTarget, sent, received)
	if err != nil {
		return nil, err
	}
	p.stage = "VM original operation"
	operation, err := p.waitInstanceOperation(ctx, s)
	if err != nil {
		return nil, err
	}
	partial, _ := json.Marshal(struct {
		Schema    string
		Operation json.RawMessage
	}{"DeploymentInstanceOperationObservedV1", operation})
	p.stage = "VM original numeric readback"
	observed, err := c.observeSubmittedInstance(ctx, s, p.instanceRequest)
	if err != nil {
		return partial, err
	}
	var op instanceSubmissionWire
	if json.Unmarshal(operation, &op) != nil {
		return partial, errInstanceInsert
	}
	canonical, _ := json.Marshal(op)
	if !bytes.Equal(canonical, observed.operation) {
		return partial, errInstanceInsert
	}
	dependencies, err := p.instanceDependencies(ctx, &s)
	if err != nil || ctx.Err() != nil || !c.clock().UTC().Before(p.until) {
		return partial, errInstanceInsert
	}
	raw, err = json.Marshal(struct {
		Schema                            string
		RequestID                         string
		Operation, Instance, Dependencies json.RawMessage
		ObservedAt                        time.Time
	}{"DeploymentInstanceVerifiedV1", id, observed.operation, observed.instance, dependencies, c.clock().UTC()})
	if err == nil {
		p.instanceSubmission, p.instanceObservation = s, observed
		p.phase, p.stage = "instance-verified", "VM durable completion"
	}
	return raw, err
}

func (p *approvedPrivateNetwork) waitInstanceOperation(ctx context.Context, s instanceSubmission) ([]byte, error) {
	c := p.owner.store.read
	common, _, err := c.readSDKIdentity(ctx, p.owner.store.runtime, commandContext{account: s.target.Account, project: s.target.Project, zone: s.target.Zone})
	if err != nil || common.projectNumber != p.owner.storage.gate.guard.ProjectNumber {
		return nil, errInstanceInsert
	}
	var first instanceSubmissionWire
	if json.Unmarshal(s.response, &first) != nil {
		return nil, errInstanceInsert
	}
	previous := s.receivedAt
	for {
		at := c.clock().UTC()
		if ctx.Err() != nil || at.Before(previous) || !at.Before(p.until) {
			return nil, errInstanceInsert
		}
		raw, err := c.readSubmittedInstanceOperation(ctx, common, s.operationName)
		now := c.clock().UTC()
		current, parseErr := parseInstanceSubmission(raw, s.target, s.dispatchedAt, now)
		var wire instanceSubmissionWire
		if err != nil || parseErr != nil || json.Unmarshal(raw, &wire) != nil || current.operationID != s.operationID || current.instanceID != s.instanceID || !wire.InsertTime.Equal(first.InsertTime) || (!first.StartTime.IsZero() && !wire.StartTime.Equal(first.StartTime)) || (!first.EndTime.IsZero() && !wire.EndTime.Equal(first.EndTime)) || now.Before(at) || !now.Before(p.until) || ctx.Err() != nil {
			return nil, errInstanceInsert
		}
		if wire.Status == "DONE" {
			return bytes.Clone(raw), nil
		}
		previous = now
		timer := time.NewTimer(min(time.Second, p.until.Sub(now)))
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, errInstanceInsert
		case <-timer.C:
		}
	}
}
