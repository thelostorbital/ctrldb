// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"net/netip"
	"time"
)

// The original router proof includes the original network, both subnets and
// automatic routes. Re-observe those identities; never adopt a namesake.
func (p *approvedPrivateNetwork) addressDependenciesUncached(ctx context.Context, until time.Time) ([]byte, error) {
	p.stage = "address dependency custody"
	if len(p.addressRouter.JSON()) == 0 || len(p.routerOperation) == 0 {
		return nil, errAddressInsert
	}
	c := p.owner.store.read
	p.stage = "address dependency identity"
	common, _, err := c.readSDKIdentity(ctx, p.owner.store.runtime, commandContext{account: p.routerTarget.Account, project: p.routerTarget.Project, region: p.routerTarget.Region})
	if err != nil || common.projectNumber != p.owner.storage.gate.guard.ProjectNumber {
		return nil, errAddressInsert
	}
	p.stage = "address dependency original operation read"
	raw, err := c.readRegionalOperation(ctx, common, p.routerSubmission.operationName)
	var current, original routerSubmissionWire
	if err != nil || decodeNetworkProviderJSON(raw, &current) != nil || json.Unmarshal(p.routerOperation, &original) != nil {
		return nil, errAddressInsert
	}
	p.stage = "address dependency original operation equality"
	a, _ := json.Marshal(current)
	b, _ := json.Marshal(original)
	if !bytes.Equal(a, b) || !c.clock().UTC().Before(until) {
		return nil, errAddressInsert
	}
	proof, err := p.verifyRouterReadback(ctx, p.routerSubmission, p.routerOperation)
	if err != nil {
		return nil, err
	}
	p.stage = "address dependency original proof equality"
	if !bytes.Equal(proof, p.routerReadback) || len(p.addressRouter.JSON()) == 0 || !c.clock().UTC().Before(until) {
		return nil, errAddressInsert
	}
	return proof, nil
}
func (p *approvedPrivateNetwork) PrepareAddress(ctx context.Context, scope control.DeploymentOwnershipScope, r provision.NetworkCreationRequest, id string, e control.OwnershipEvidence, parents control.DeploymentPrivateNetworkEvidence) (raw []byte, until time.Time, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	if p.phase != "egress-verified" || r.ResourceID != "address" || len(parents.JSON()) == 0 || !bytes.Equal(parents.JSON(), p.routerParents.JSON()) {
		return nil, time.Time{}, errAddressInsert
	}
	until, err = p.admit(ctx, scope, r, id, e)
	if err != nil {
		return nil, time.Time{}, err
	}
	p.stage = "address dependencies and permissions"
	p.until = until
	target := sdkAddressInsertTarget{Account: scope.Account, Project: scope.Project, Region: r.Region, RequestID: id, SubnetID: p.primary.submission.subnetID, Body: bytes.Clone(r.Body)}
	if !target.valid() {
		return nil, time.Time{}, errAddressInsert
	}
	var body provisionedAddressBody
	if json.Unmarshal(r.Body, &body) != nil {
		return nil, time.Time{}, errAddressInsert
	}
	var subnet provisionedSubnetBody
	if json.Unmarshal(p.primary.submission.target.Body, &subnet) != nil {
		return nil, time.Time{}, errAddressInsert
	}
	prefix, parseErr := netip.ParsePrefix(subnet.CIDR)
	ip, ipErr := netip.ParseAddr(body.Address)
	if parseErr != nil || ipErr != nil || !prefix.Contains(ip) || p.primary.submission.target.Region != r.Region || body.Subnetwork != "projects/"+r.Project+"/regions/"+r.Region+"/subnetworks/"+p.primary.submission.subnetName {
		return nil, time.Time{}, errAddressInsert
	}

	c := p.owner.store.read
	before, err := p.addressDependencies(ctx, until)
	if err != nil {
		return nil, time.Time{}, err
	}
	common, _, err := c.readSDKIdentity(ctx, p.owner.store.runtime, commandContext{account: scope.Account, project: scope.Project, region: r.Region})
	if err != nil {
		return nil, time.Time{}, err
	}
	permissions, err := c.readAddressPermissions(ctx, common, addressPermissionsTarget{scope.Account, scope.Project, r.Region, body.Name, p.primary.submission.subnetID}, until)
	if err != nil || !permissions.granted() {
		return nil, time.Time{}, errAddressInsert
	}
	if err := c.requireAddressAbsence(ctx, common, r.Region, body.Name); err != nil {
		return nil, time.Time{}, err
	}
	after, err := p.addressDependencies(ctx, until)
	if err != nil || !bytes.Equal(before, after) {
		return nil, time.Time{}, errAddressInsert
	}
	raw, err = json.Marshal(struct {
		Schema       string
		Scope        control.DeploymentOwnershipScope
		Target       sdkAddressInsertTarget
		Dependencies json.RawMessage
		Permissions  addressPermissionsWire
		ValidUntil   time.Time
	}{"DeploymentAddressPreparationV1", scope, target, after, permissions, until})
	if err != nil || !c.clock().UTC().Before(until) {
		return nil, time.Time{}, errAddressInsert
	}
	p.addressTarget, p.addressPreparation, p.until, p.phase = target, bytes.Clone(raw), until, "address-prepared"
	return raw, until, nil
}
func (p *approvedPrivateNetwork) InsertAddress(ctx context.Context, r provision.NetworkCreationRequest, id string, preparation []byte) (raw []byte, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	if p.phase != "address-prepared" || id != p.addressTarget.RequestID || !bytes.Equal(preparation, p.addressPreparation) || !p.matches(r, "address", p.owner.store.read.clock().UTC()) || len(p.routerParents.JSON()) == 0 || len(p.addressRouter.JSON()) == 0 || !p.current(ctx) {
		return nil, errAddressInsert
	}
	p.phase, p.stage = "address-sent", "address insert"
	raw, err = p.owner.store.read.boundary.insertProvisionedAddress(ctx, p.owner.store.runtime, p.addressTarget)
	p.addressResponse = bytes.Clone(raw)
	return raw, err
}
func (p *approvedPrivateNetwork) VerifyAddress(ctx context.Context, r provision.NetworkCreationRequest, id string, preparation, response []byte, sent, received time.Time) (raw []byte, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	defer func() {
		if err != nil && ctx.Err() != nil {
			p.stage += ": observation context ended"
		}
	}()
	if p.failed || p.phase != "address-sent" || id != p.addressTarget.RequestID || !bytes.Equal(preparation, p.addressPreparation) || !bytes.Equal(response, p.addressResponse) || !p.matches(r, "address", p.owner.store.read.clock().UTC()) || len(p.routerParents.JSON()) == 0 {
		return nil, errAddressInsert
	}
	p.stage = "address original submission verification"
	c := p.owner.store.read
	submission, err := parseAddressSubmission(response, p.addressTarget, sent, received)
	if err != nil {
		return nil, err
	}
	p.stage = "address original operation completion"
	operation, err := c.waitOriginalAddressOperation(ctx, submission, p.owner.storage.gate.guard.ProjectNumber, p.until, time.Second)
	if err != nil {
		return nil, err
	}
	// Preserve the original completed operation if any dependent read later fails.
	partial, _ := json.Marshal(struct {
		Schema    string
		Operation json.RawMessage
	}{"DeploymentAddressOperationObservedV1", operation})
	p.stage = "address original reservation readback"
	readback, err := p.verifyAddressReadback(ctx, submission, operation)
	if err != nil {
		return partial, err
	}
	raw, err = json.Marshal(struct {
		Schema                            string
		Scope                             control.DeploymentOwnershipScope
		PreparationSHA256, ResponseSHA256 string
		Operation, Readback               json.RawMessage
		ObservedAt                        time.Time
	}{"DeploymentAddressVerifiedV1", p.owner.storage.gate.approval.Scope(), backupHash(preparation), backupHash(response), operation, readback, c.clock().UTC()})
	if err == nil {
		p.phase = "address-verified"
		p.addressSubmission, p.addressOperation, p.addressReadback = submission, bytes.Clone(operation), bytes.Clone(readback)
		p.stage = "address durable completion"
	}
	return raw, err
}

// requireAddressAbsence retains the ordered resource and pending-operation checks
// before preparation can authorize an address insertion.
func (c *ReadClient) requireAddressAbsence(ctx context.Context, common commandContext, region, name string) error {
	reads := []func() ([]byte, error){
		func() ([]byte, error) { return c.readAddressAbsence(ctx, common, region, name) },
		func() ([]byte, error) {
			return c.run(ctx, "address absence", globalArguments(common, "compute", "operations", "list", "--regions="+region, "--filter=targetLink=https://www.googleapis.com/compute/v1/projects/"+common.project+"/regions/"+region+"/addresses/"+name+" AND status!=DONE", "--format=json(id,status)"))
		},
	}
	for _, read := range reads {
		found, err := read()
		var items []json.RawMessage
		if err != nil || decodeProviderJSON(found, &items, false) != nil || items == nil || len(items) != 0 {
			return errAddressInsert
		}
	}
	return nil
}
