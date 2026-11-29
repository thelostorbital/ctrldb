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

type deploymentDiskStage struct {
	target                 sdkDiskInsertTarget
	readiness              PlannedDiskReadiness
	dependencies, response []byte
}
type deploymentDiskResult struct {
	request     provision.DiskCreationRequest
	submission  diskSubmission
	observation diskInsertionObservation
}

func (r *approvedDeploymentPrerequisites) createDisks(ctx context.Context) (response []byte, err error) {
	if ctx == nil || ctx.Err() != nil || r == nil || r.provider == nil || len(r.Firewall.JSON()) == 0 {
		return nil, errDiskInsert
	}
	p := r.provider
	p.mu.Lock()
	if p.disksStarted || p.failed || p.phase != "admin-firewall-verified" {
		p.mu.Unlock()
		return nil, errDiskInsert
	}
	p.disksStarted, p.diskFirewall = true, r.Firewall
	p.mu.Unlock()
	defer func() {
		if err != nil {
			_ = p.owner.manager.Stop(context.Background())
			err = fmt.Errorf("%w; %s", err, p.stage)
		}
	}()
	g := p.owner.storage.gate
	options := control.DeploymentDiskOptions{Owner: p.owner.binding, Approval: g.approval, Provider: p, Directory: g.journal.directory, Clock: g.read.clock}
	r.BootDisk, response, err = control.CreateDeploymentBootDisk(ctx, options, r.Firewall)
	if err != nil {
		return response, err
	}
	p.diskBoot = r.BootDisk
	r.DataDisk, response, err = control.CreateDeploymentDataDisk(ctx, options, r.BootDisk)
	return response, err
}

func (p *approvedPrivateNetwork) matchesDisk(r provision.DiskCreationRequest, at time.Time) bool {
	want, err := p.plan.DiskRequest(r.ResourceID, at)
	if err != nil {
		return false
	}
	a, _ := json.Marshal(r)
	b, _ := json.Marshal(want)
	return bytes.Equal(a, b)
}
func (p *approvedPrivateNetwork) diskDependenciesUncached(ctx context.Context, kind string) ([]byte, error) {
	if len(p.diskFirewall.JSON()) == 0 {
		return nil, errDiskInsert
	}
	firewall, err := p.verifyFirewallReadback(ctx, p.firewallSubmission, p.firewallOperation)
	if err != nil {
		return nil, err
	}
	var boot json.RawMessage
	if kind == "data-disk" {
		original, ok := p.disks["boot-disk"]
		if !ok || len(p.diskBoot.JSON()) == 0 {
			return nil, errDiskInsert
		}
		p.stage = "data disk original boot disk readback"
		observed, err := p.owner.store.read.observeSubmittedDisk(ctx, original.submission, original.request)
		if err != nil || !bytes.Equal(observed.operation, original.observation.operation) {
			return nil, errDiskInsert
		}
		var before, after struct{ Disk json.RawMessage }
		if json.Unmarshal(original.observation.disk.JSON(), &before) != nil || json.Unmarshal(observed.disk.JSON(), &after) != nil || len(before.Disk) == 0 || !bytes.Equal(before.Disk, after.Disk) {
			return nil, errDiskInsert
		}
		boot = after.Disk
	}
	return json.Marshal(struct {
		Firewall json.RawMessage
		Boot     json.RawMessage `json:",omitempty"`
	}{firewall, boot})
}
func (p *approvedPrivateNetwork) RevalidateDisk(ctx context.Context, scope control.DeploymentOwnershipScope, r provision.DiskCreationRequest, id string, e control.OwnershipEvidence) (until time.Time, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	c := p.owner.store.read
	expected := "admin-firewall-verified"
	if r.ResourceID == "data-disk" {
		expected = "boot-disk-verified"
	}
	if p.phase != expected || !p.matchesDisk(r, c.clock().UTC()) || len(p.diskFirewall.JSON()) == 0 {
		return time.Time{}, errDiskInsert
	}
	until, err = p.admitResource(ctx, scope, r.ResourceID, id, r, e)
	if err != nil {
		return time.Time{}, err
	}
	p.until = until
	p.stage = r.ResourceID + " original dependencies"
	before, err := p.diskDependencies(ctx, r.ResourceID)
	if err != nil {
		return time.Time{}, err
	}
	p.stage = r.ResourceID + " absence image and permissions"
	readiness, err := c.ObservePlannedDiskReadiness(ctx, p.plan, r.ResourceID)
	if err != nil || readiness.ProjectNumber() != p.owner.storage.gate.guard.ProjectNumber {
		return time.Time{}, errDiskInsert
	}
	if readiness.ValidUntil().Before(until) {
		until = readiness.ValidUntil()
	}
	p.until = until
	after, err := p.diskDependencies(ctx, r.ResourceID)
	if err != nil || !bytes.Equal(before, after) || !readiness.FreshFor(p.plan, r.ResourceID, c.clock().UTC()) || ctx.Err() != nil || !c.clock().UTC().Before(until) {
		return time.Time{}, errDiskInsert
	}
	target := sdkDiskInsertTarget{scope.Account, scope.Project, r.Zone, id, bytes.Clone(r.Body)}
	if !target.valid() {
		return time.Time{}, errDiskInsert
	}
	g := p.owner.storage.gate
	g.mu.Lock()
	err = g.journal.write(r.ResourceID+"-readiness", struct {
		Schema                  string
		Target                  sdkDiskInsertTarget
		Readiness, Dependencies json.RawMessage
		ValidUntil              time.Time
	}{"DeploymentDiskReadinessV1", target, readiness.JSON(), after, until})
	g.mu.Unlock()
	if err != nil || ctx.Err() != nil || !c.clock().UTC().Before(until) {
		return time.Time{}, errDiskInsert
	}
	p.diskStage = &deploymentDiskStage{target: target, readiness: readiness, dependencies: bytes.Clone(after)}
	p.phase = r.ResourceID + "-prepared"
	return until, nil
}
func (p *approvedPrivateNetwork) InsertDisk(ctx context.Context, r provision.DiskCreationRequest, id string) (raw []byte, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	c := p.owner.store.read
	s := p.diskStage
	if p.failed || s == nil || p.phase != r.ResourceID+"-prepared" || id != s.target.RequestID || !p.matchesDisk(r, c.clock().UTC()) || !bytes.Equal(r.Body, s.target.Body) || len(p.diskFirewall.JSON()) == 0 || !s.readiness.FreshFor(p.plan, r.ResourceID, c.clock().UTC()) || !p.current(ctx) {
		return nil, errDiskInsert
	}
	if !s.readiness.FreshFor(p.plan, r.ResourceID, c.clock().UTC()) || !c.clock().UTC().Before(p.until) {
		return nil, errDiskInsert
	}
	p.phase, p.stage = r.ResourceID+"-sent", r.ResourceID+" insert"
	if c.googleIdentity != nil {
		raw, err = c.googleIdentity.insertDisk(ctx, s.target)
		if err != nil {
			err = errDiskInsert
		}
	} else {
		raw, err = c.boundary.insertProvisionedDisk(ctx, p.owner.store.runtime, s.target)
	}
	s.response = bytes.Clone(raw)
	return raw, err
}
func (p *approvedPrivateNetwork) VerifyDisk(ctx context.Context, r provision.DiskCreationRequest, id string, response []byte, sent, received time.Time) (raw []byte, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	if !p.failed {
		p.openVerification()
	}
	c := p.owner.store.read
	s := p.diskStage
	if p.failed || s == nil || p.phase != r.ResourceID+"-sent" || id != s.target.RequestID || !bytes.Equal(response, s.response) || !p.matchesDisk(r, c.clock().UTC()) {
		return nil, errDiskInsert
	}
	submission, err := parseDiskSubmission(response, s.target, sent, received)
	if err != nil {
		return nil, err
	}
	p.stage = r.ResourceID + " original operation"
	operation, err := p.waitDiskOperation(ctx, submission)
	if err != nil {
		return nil, err
	}
	partial, _ := json.Marshal(struct {
		Schema    string
		Operation json.RawMessage
	}{"DeploymentDiskOperationObservedV1", operation})
	p.stage = r.ResourceID + " original numeric disk readback"
	observation, err := c.observeSubmittedDisk(ctx, submission, r)
	if err != nil {
		return partial, err
	}
	var completed diskSubmissionWire
	if json.Unmarshal(operation, &completed) != nil {
		return partial, errDiskInsert
	}
	expectedOperation, _ := json.Marshal(completed.diskInsertionWire)
	if !bytes.Equal(expectedOperation, observation.operation) {
		return partial, errDiskInsert
	}
	after, err := p.diskDependencies(ctx, r.ResourceID)
	if err != nil || !bytes.Equal(s.dependencies, after) || ctx.Err() != nil || !c.clock().UTC().Before(p.until) {
		return partial, errDiskInsert
	}
	raw, err = json.Marshal(struct {
		Schema                        string
		RequestID                     string
		Operation, Disk, Dependencies json.RawMessage
		ObservedAt                    time.Time
	}{"DeploymentDiskVerifiedV1", id, observation.operation, observation.disk.JSON(), after, c.clock().UTC()})
	if err == nil {
		if p.disks == nil {
			p.disks = map[string]deploymentDiskResult{}
		}
		p.disks[r.ResourceID] = deploymentDiskResult{r, submission, observation}
		p.phase, p.stage = r.ResourceID+"-verified", r.ResourceID+" durable completion"
	}
	return raw, err
}

// Poll only the returned zonal operation; the original UUID and numeric disk
// identity remain fixed. A timeout never authorizes a second insertion.
func (p *approvedPrivateNetwork) waitDiskOperation(ctx context.Context, s diskSubmission) ([]byte, error) {
	c := p.owner.store.read
	common, _, err := c.readSDKIdentity(ctx, p.owner.store.runtime, commandContext{account: s.target.Account, project: s.target.Project, zone: s.target.Zone})
	if err != nil || common.projectNumber != p.owner.storage.gate.guard.ProjectNumber {
		return nil, errDiskInsert
	}
	var first diskSubmissionWire
	if json.Unmarshal(s.response, &first) != nil {
		return nil, errDiskInsert
	}
	previous := s.receivedAt
	for {
		at := c.clock().UTC()
		if ctx.Err() != nil || at.Before(previous) || !at.Before(p.until) {
			return nil, errDiskInsert
		}
		raw, err := c.readSubmittedDiskOperation(ctx, common, s.operationName)
		now := c.clock().UTC()
		current, parseErr := parseDiskSubmission(raw, s.target, s.dispatchedAt, now)
		var wire diskSubmissionWire
		if err != nil || parseErr != nil || json.Unmarshal(raw, &wire) != nil || current.operationID != s.operationID || current.diskID != s.diskID || !wire.InsertTime.Equal(first.InsertTime) || (!first.StartTime.IsZero() && !wire.StartTime.Equal(first.StartTime)) || (!first.EndTime.IsZero() && !wire.EndTime.Equal(first.EndTime)) || now.Before(at) || !now.Before(p.until) || ctx.Err() != nil {
			return nil, errDiskInsert
		}
		if wire.Status == "DONE" {
			return bytes.Clone(raw), nil
		}
		previous = now
		delay := time.Second
		if remaining := p.until.Sub(now); remaining < delay {
			delay = remaining
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, errDiskInsert
		case <-timer.C:
		}
	}
}
