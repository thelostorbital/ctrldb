// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"sort"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// Read the exact original parent and both original children. The restore route
// delta also preserves the previously verified default and primary routes.
func (p *approvedPrivateNetwork) routerDependenciesUncached(ctx context.Context, until time.Time) ([]byte, error) {
	p.stage = "network dependency custody"
	c := p.owner.store.read
	if len(p.routerParents.JSON()) == 0 || p.restore.submission.subnetID == "" {
		return nil, errRouterInsert
	}
	p.stage = "network dependency identity"
	common, _, err := c.readSDKIdentity(ctx, p.owner.store.runtime, commandContext{account: p.parent.target.Account, project: p.parent.target.Project, region: p.restore.submission.target.Region})
	if err != nil || common.projectNumber != p.owner.storage.gate.guard.ProjectNumber {
		return nil, errRouterInsert
	}
	var rows []json.RawMessage
	var previous []byte
	for pass := 0; pass < 2; pass++ {
		if ctx.Err() != nil || !c.clock().UTC().Before(until) {
			return nil, errRouterInsert
		}
		rows = nil
		p.stage = "network dependency original operation"
		raw, err := c.run(ctx, "router original parent operation", globalArguments(common, "compute", "operations", "describe", p.parent.operationName, "--global", "--format=json("+submittedNetworkOperationFields+")"))
		if err != nil {
			return nil, err
		}
		op, err := completedParentOperation(raw, p.parent, c.clock().UTC())
		if err != nil {
			return nil, err
		}
		var original plannedNetworkVerification
		canonicalOperation, _ := json.Marshal(op)
		if json.Unmarshal(p.parentProof, &original) != nil || !bytes.Equal(canonicalOperation, original.Operation) {
			return nil, errRouterInsert
		}
		paths := []string{}
		for _, child := range []subnetParentAttachment{p.primary, p.restore} {
			s := child.submission
			p.stage = "subnet dependency original operation"
			raw, err := c.run(ctx, "router original subnet operation", globalArguments(common, "compute", "operations", "describe", s.operationName, "--region="+s.target.Region, "--format=json("+submittedNetworkOperationFields+",region)"))
			if err != nil {
				return nil, err
			}
			current, err := parseSubnetSubmission(raw, s.target, s.dispatchedAt, c.clock().UTC())
			if err != nil || current.operationID != s.operationID || current.subnetID != s.subnetID {
				return nil, errRouterInsert
			}
			var wire subnetSubmissionWire
			if json.Unmarshal(raw, &wire) != nil || wire.Status != "DONE" {
				return nil, errRouterInsert
			}
			canonical, _ := json.Marshal(wire)
			if !bytes.Equal(canonical, child.proof.operation) {
				return nil, errRouterInsert
			}
			rows = append(rows, canonical)
			p.stage = "subnet dependency numeric readback"
			raw, err = c.run(ctx, "router original subnet", globalArguments(common, "compute", "networks", "subnets", "describe", s.subnetID, "--region="+s.target.Region, "--format=json("+submittedSubnetFields+")"))
			if err != nil {
				return nil, err
			}
			actual, err := matchSubmittedSubnet(raw, s, wire)
			if err != nil || !bytes.Equal(actual, child.proof.subnet) {
				return nil, errRouterInsert
			}
			rows = append(rows, actual)
			paths = append(paths, "projects/"+s.target.Project+"/regions/"+s.target.Region+"/subnetworks/"+s.subnetName)
		}
		p.stage = "network dependency numeric readback"
		raw, err = c.run(ctx, "router original network", globalArguments(common, "compute", "networks", "describe", p.parent.networkID, "--format=json("+submittedNetworkFields+")"))
		if err != nil {
			return nil, err
		}
		network, err := matchSubmittedNetworkAttachments(raw, p.parent, op, paths)
		if err != nil {
			return nil, err
		}
		rows = append(rows, network)
		p.stage = "network dependency routes"
		raw, err = c.run(ctx, "router original routes", submittedSubnetRouteArguments(common, p.restore.submission.target))
		if err != nil {
			return nil, err
		}
		var restoreOp subnetSubmissionWire
		if json.Unmarshal(p.restore.proof.operation, &restoreOp) != nil {
			return nil, errRouterInsert
		}
		route, err := parseSubnetRouteDelta(raw, p.subnet.baseline.routes, p.restore.submission.target, p.restore.submission.dispatchedAt, restoreOp.EndTime)
		if err != nil || route != p.restore.proof.route {
			return nil, errRouterInsert
		}
		var routes []networkRouteWire
		if decodeSubnetRouteInventory(raw, &routes) != nil {
			return nil, errRouterInsert
		}
		sort.Slice(routes, func(i, j int) bool { return routes[i].ID < routes[j].ID })
		canonical, _ := json.Marshal(routes)
		rows = append(rows, canonical)
		encoded, _ := json.Marshal(rows)
		if pass > 0 && !bytes.Equal(previous, encoded) {
			return nil, errRouterInsert
		}
		previous = encoded
	}
	p.stage = "network dependency final identity"
	final, _, err := c.readSDKIdentity(ctx, p.owner.store.runtime, common)
	if err != nil || final != common || ctx.Err() != nil || !c.clock().UTC().Before(until) || len(p.routerParents.JSON()) == 0 {
		return nil, errRouterInsert
	}
	return previous, nil
}

func (p *approvedPrivateNetwork) PrepareRouter(ctx context.Context, scope control.DeploymentOwnershipScope, r provision.NetworkCreationRequest, id string, e control.OwnershipEvidence, parents control.DeploymentPrivateNetworkEvidence) (raw []byte, until time.Time, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	if p.phase != "complete" || r.ResourceID != "router" || len(parents.JSON()) == 0 || !bytes.Equal(parents.JSON(), p.routerParents.JSON()) {
		return nil, time.Time{}, errRouterInsert
	}
	until, err = p.admit(ctx, scope, r, id, e)
	if err != nil {
		return nil, time.Time{}, err
	}
	p.stage = "router dependencies and permissions"
	target := sdkRouterInsertTarget{Account: scope.Account, Project: scope.Project, Region: r.Region, RequestID: id, NetworkID: p.parent.networkID, SubnetIDs: []string{p.primary.submission.subnetID, p.restore.submission.subnetID}, Body: bytes.Clone(r.Body)}
	if !target.valid() {
		return nil, time.Time{}, errRouterInsert
	}
	var body provisionedRouterBody
	if json.Unmarshal(r.Body, &body) != nil {
		return nil, time.Time{}, errRouterInsert
	}
	for i, child := range []subnetParentAttachment{p.primary, p.restore} {
		if child.submission.target.Region != r.Region || body.NATs[0].Subnets[i].Name != "projects/"+r.Project+"/regions/"+r.Region+"/subnetworks/"+child.submission.subnetName {
			return nil, time.Time{}, errRouterInsert
		}
	}
	c := p.owner.store.read
	before, err := p.routerDependencies(ctx, until)
	if err != nil {
		return nil, time.Time{}, err
	}
	common, _, err := c.readSDKIdentity(ctx, p.owner.store.runtime, commandContext{account: scope.Account, project: scope.Project, region: r.Region})
	if err != nil {
		return nil, time.Time{}, err
	}
	permissions, err := c.readRouterPermissions(ctx, common, routerPermissionsTarget{scope.Account, scope.Project, r.Region, body.Name, p.parent.networkID}, until)
	if err != nil || !permissions.granted() {
		return nil, time.Time{}, errRouterInsert
	}
	for _, args := range [][]string{
		globalArguments(common, "compute", "routers", "list", "--regions="+r.Region, exactNameFilter(body.Name), "--format=json(id,name,selfLink)"),
		globalArguments(common, "compute", "operations", "list", "--regions="+r.Region, "--filter=targetLink=https://www.googleapis.com/compute/v1/projects/"+r.Project+"/regions/"+r.Region+"/routers/"+body.Name+" AND status!=DONE", "--format=json(id,status)"),
	} {
		found, readErr := c.run(ctx, "router absence", args)
		var items []json.RawMessage
		if readErr != nil || decodeProviderJSON(found, &items, false) != nil || items == nil || len(items) != 0 {
			return nil, time.Time{}, errRouterInsert
		}
	}
	after, err := p.routerDependencies(ctx, until)
	if err != nil || !bytes.Equal(before, after) {
		return nil, time.Time{}, errRouterInsert
	}
	raw, err = json.Marshal(struct {
		Schema       string
		Scope        control.DeploymentOwnershipScope
		Target       sdkRouterInsertTarget
		Dependencies json.RawMessage
		Permissions  routerPermissionsWire
		ValidUntil   time.Time
	}{"DeploymentRouterPreparationV1", scope, target, after, permissions, until})
	if err != nil || !c.clock().UTC().Before(until) {
		return nil, time.Time{}, errRouterInsert
	}
	p.routerTarget, p.routerPreparation, p.until, p.phase = target, bytes.Clone(raw), until, "router-prepared"
	return raw, until, nil
}
func (p *approvedPrivateNetwork) InsertRouter(ctx context.Context, r provision.NetworkCreationRequest, id string, preparation []byte) (raw []byte, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	if p.phase != "router-prepared" || id != p.routerTarget.RequestID || !bytes.Equal(preparation, p.routerPreparation) || !p.matches(r, "router", p.owner.store.read.clock().UTC()) || len(p.routerParents.JSON()) == 0 || !p.current(ctx) {
		return nil, errRouterInsert
	}
	p.phase, p.stage = "router-sent", "router insert"
	raw, err = p.owner.store.read.boundary.insertProvisionedRouter(ctx, p.owner.store.runtime, p.routerTarget)
	p.routerResponse = bytes.Clone(raw)
	return raw, err
}
func (p *approvedPrivateNetwork) VerifyRouter(ctx context.Context, r provision.NetworkCreationRequest, id string, preparation, response []byte, sent, received time.Time) (raw []byte, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	if p.failed || p.phase != "router-sent" || id != p.routerTarget.RequestID || !bytes.Equal(preparation, p.routerPreparation) || !bytes.Equal(response, p.routerResponse) || !p.matches(r, "router", p.owner.store.read.clock().UTC()) || len(p.routerParents.JSON()) == 0 {
		return nil, errRouterInsert
	}
	p.stage = "router original operation and NAT verification"
	c := p.owner.store.read
	submission, err := parseRouterSubmission(response, p.routerTarget, sent, received)
	if err != nil {
		return nil, err
	}
	operation, err := c.waitOriginalRouterOperation(ctx, submission, p.owner.storage.gate.guard.ProjectNumber, p.until, time.Second)
	if err != nil {
		return nil, err
	}
	// Preserve the original completed operation if any dependent read later fails.
	partial, _ := json.Marshal(struct {
		Schema    string
		Operation json.RawMessage
	}{"DeploymentRouterOperationObservedV1", operation})
	readback, err := p.verifyRouterReadback(ctx, submission, operation)
	if err != nil {
		return partial, err
	}
	raw, err = json.Marshal(struct {
		Schema                            string
		Scope                             control.DeploymentOwnershipScope
		PreparationSHA256, ResponseSHA256 string
		Operation, Readback               json.RawMessage
		ObservedAt                        time.Time
	}{"DeploymentRouterVerifiedV1", p.owner.storage.gate.approval.Scope(), backupHash(preparation), backupHash(response), operation, readback, c.clock().UTC()})
	if err == nil {
		p.phase, p.stage = "egress-verified", "router durable completion"
		p.routerSubmission, p.routerOperation, p.routerReadback = submission, bytes.Clone(operation), bytes.Clone(readback)
	}
	return raw, err
}
