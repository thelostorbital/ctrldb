// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// The reviewed ctrldb-bootstrap executable is uploaded create-only to the
// control bucket after the original VM and before the host read grant that
// lets the VM fetch it for its first-boot announcement (owner decision
// 1 Dec 2026). The bytes are the operator's release artifact checked against
// the plan's pin; the upload is dispatched once and verified by readback.

func (p *approvedPrivateNetwork) PrepareBootstrapObject(ctx context.Context, scope control.DeploymentOwnershipScope, r provision.ResourceCreationRequest, id string, e control.OwnershipEvidence, parents control.DeploymentPrivateNetworkEvidence) (raw []byte, until time.Time, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	s := p.hostAccess
	if s == nil || p.phase != "instance-verified" || r.ResourceID != "bootstrap-object" || !p.matchesHostAccess(r) || !bytes.Equal(parents.JSON(), p.routerParents.JSON()) || len(s.executable) == 0 {
		return nil, time.Time{}, errBootstrapObject
	}
	var body provision.BootstrapObjectBody
	decoder := json.NewDecoder(bytes.NewReader(r.Body))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&body) != nil {
		return nil, time.Time{}, errBootstrapObject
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
		return nil, time.Time{}, errBootstrapObject
	}
	target, err := newBootstrapObjectTarget(scope.Account, scope.Project, common.projectNumber, id, body, s.executable)
	if err != nil {
		return nil, time.Time{}, err
	}
	reader, err := c.prepareBackupAccessReader(ctx, common)
	if err != nil {
		return nil, time.Time{}, err
	}
	name := "projects/_/buckets/" + target.Bucket + "/objects/" + target.Object
	// Policy Troubleshooter accepts no object as the resource (HTTP 400,
	// INVALID_RESOURCE_NAME; live attempt 103): the bucket is the resource and
	// the object stays in the condition context, as for the backup buckets.
	probe := backupAccessProbe{Probe: IAMProbe{StepID: r.ResourceID, Principal: scope.Account, Permission: "storage.objects.create", FullResourceName: "//storage.googleapis.com/projects/_/buckets/" + target.Bucket,
		ResourceName: name, ResourceService: "storage.googleapis.com", ResourceType: "storage.googleapis.com/Object"}, Expectation: backupAccessGranted}
	var decisions []byte
	for pass := 0; pass < 2; pass++ {
		d, readErr := reader.readDecision(ctx, probe)
		if readErr != nil {
			return nil, time.Time{}, readErr
		}
		encoded, _ := json.Marshal(d)
		if pass > 0 && !bytes.Equal(decisions, encoded) {
			return nil, time.Time{}, errBootstrapObject
		}
		decisions = encoded
	}
	after, err := p.hostAccessDependencies(ctx)
	if err != nil || !bytes.Equal(before, after) || ctx.Err() != nil || !c.clock().UTC().Before(until) {
		return nil, time.Time{}, errBootstrapObject
	}
	raw, err = json.Marshal(struct {
		Schema                   string
		Target                   bootstrapObjectTarget
		Dependencies, Permission json.RawMessage
		ValidUntil               time.Time
	}{"DeploymentBootstrapObjectPreparationV1", target, after, decisions, until})
	if err == nil {
		s.object = target
		s.preparation = bytes.Clone(raw)
		p.phase = r.ResourceID + "-prepared"
	}
	return raw, until, err
}

func (p *approvedPrivateNetwork) InsertBootstrapObject(ctx context.Context, r provision.ResourceCreationRequest, id string, preparation []byte) (raw []byte, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	s := p.hostAccess
	if s == nil || p.failed || p.phase != "bootstrap-object-prepared" || id != s.object.RequestID || !bytes.Equal(preparation, s.preparation) || !p.matchesHostAccess(r) || !p.current(ctx) || len(p.hostVM.JSON()) == 0 {
		return nil, errBootstrapObject
	}
	p.phase, p.stage = "bootstrap-object-sent", "bootstrap-object single dispatch"
	raw, err = p.owner.store.read.googleIdentity.insertBootstrapObject(ctx, s.object, s.executable)
	s.response = bytes.Clone(raw)
	return raw, err
}

func (p *approvedPrivateNetwork) VerifyBootstrapObject(ctx context.Context, r provision.ResourceCreationRequest, id string, preparation, response []byte, sent, received time.Time) (raw []byte, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	s := p.hostAccess
	c := p.owner.store.read
	if s == nil || p.failed || p.phase != "bootstrap-object-sent" || id != s.object.RequestID || !bytes.Equal(preparation, s.preparation) || !bytes.Equal(response, s.response) || !p.matchesHostAccess(r) || received.Before(sent) {
		return nil, errBootstrapObject
	}
	p.stage = "bootstrap-object original response and independent readback"
	uploaded, err := parseBootstrapObjectObservation(response)
	if err != nil || !uploaded.matches(s.object) {
		return nil, errBootstrapObject
	}
	observed, err := c.googleIdentity.readBootstrapObject(ctx, s.object)
	if err != nil {
		return nil, err
	}
	current, err := parseBootstrapObjectObservation(observed)
	if err != nil || current != uploaded {
		return bytes.Clone(observed), errBootstrapObject
	}
	dependencies, err := p.hostAccessDependencies(ctx)
	if err != nil || ctx.Err() != nil || !c.clock().UTC().Before(p.until) {
		return bytes.Clone(observed), errBootstrapObject
	}
	raw, err = json.Marshal(struct {
		Schema, RequestID    string
		Result, Dependencies json.RawMessage
		ObservedAt           time.Time
	}{"DeploymentBootstrapObjectVerifiedV1", id, observed, dependencies, c.clock().UTC()})
	if err == nil {
		p.phase, p.stage = "bootstrap-object-verified", "bootstrap-object durable completion"
	}
	return raw, err
}
