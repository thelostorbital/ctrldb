// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func (p *approvedPrivateNetwork) instanceRequestMatchesOriginals(r provision.InstanceCreationRequest) bool {
	var b instanceExpectedBody
	var address provisionedAddressBody
	if json.Unmarshal(r.Body, &b) != nil || json.Unmarshal(p.addressTarget.Body, &address) != nil || len(b.Disks) != 2 || len(b.NetworkInterfaces) != 1 || len(b.ServiceAccounts) != 1 {
		return false
	}
	for i, kind := range []string{"boot-disk", "data-disk"} {
		d, ok := p.disks[kind]
		if !ok || d.request.Project != r.Project || d.request.Zone != r.Zone || b.Disks[i].Source != "projects/"+r.Project+"/zones/"+r.Zone+"/disks/"+d.submission.diskName {
			return false
		}
	}
	n := b.NetworkInterfaces[0]
	return n.Network == "projects/"+r.Project+"/global/networks/"+p.parent.networkName && n.Subnetwork == "projects/"+r.Project+"/regions/"+p.primary.submission.target.Region+"/subnetworks/"+p.primary.submission.subnetName && n.NetworkIP == address.Address && b.ServiceAccounts[0].Email == p.identities["host-identity"].Email
}

// The only admitted dependency transition is unused -> attached to this
// original VM. Preserve actual provider bytes alongside the unchanged profile.
func (p *approvedPrivateNetwork) instanceDependenciesUncached(ctx context.Context, vm *instanceSubmission) ([]byte, error) {
	c := p.owner.store.read
	if len(p.instanceDisks.JSON()) == 0 {
		return nil, errInstanceInsert
	}
	ancestors, err := p.instanceAncestors(ctx, vm)
	if err != nil {
		return nil, err
	}
	common, _, err := c.readSDKIdentity(ctx, p.owner.store.runtime, commandContext{account: p.instanceTarget.Account, project: p.instanceTarget.Project, zone: p.instanceTarget.Zone})
	if err != nil || common.projectNumber != p.owner.storage.gate.guard.ProjectNumber {
		return nil, errInstanceInsert
	}
	var previous []byte
	for pass := 0; pass < 2; pass++ {
		if ctx.Err() != nil || !c.clock().UTC().Before(p.until) {
			return nil, errInstanceInsert
		}
		rows := []json.RawMessage{ancestors}
		for _, kind := range []string{"host-identity", "transfer-identity"} {
			identity, err := p.readIdentityIncarnation(ctx, p.identityTargets[kind], p.identities[kind])
			if err != nil {
				return nil, err
			}
			rows = append(rows, identity)
		}
		raw, err := p.instanceAddressDependency(ctx, common, vm)
		if err != nil {
			return nil, err
		}
		rows = append(rows, raw)
		firewall, err := p.instanceFirewallDependency(ctx, common)
		if err != nil {
			return nil, err
		}
		rows = append(rows, firewall)
		for _, kind := range []string{"boot-disk", "data-disk"} {
			disk, err := p.instanceDiskDependency(ctx, common, kind, vm)
			if err != nil {
				return nil, err
			}
			rows = append(rows, disk)
		}
		encoded, _ := json.Marshal(rows)
		if pass > 0 && !bytes.Equal(previous, encoded) {
			return nil, errInstanceInsert
		}
		previous = encoded
	}
	after, err := p.instanceAncestors(ctx, vm)
	if err != nil || !bytes.Equal(ancestors, after) || len(p.instanceDisks.JSON()) == 0 || ctx.Err() != nil || !c.clock().UTC().Before(p.until) {
		return nil, errInstanceInsert
	}
	return previous, nil
}

func (p *approvedPrivateNetwork) instanceFirewallDependency(ctx context.Context, common commandContext) ([]byte, error) {
	raw, err := p.owner.store.read.readOriginalFirewall(ctx, common, p.firewallSubmission.firewallID)
	var op networkSubmissionWire
	if err != nil || json.Unmarshal(p.firewallOperation, &op) != nil {
		return nil, errInstanceInsert
	}
	return matchProvisionedFirewall(raw, p.firewallSubmission, op)
}

func (p *approvedPrivateNetwork) instanceAddressDependency(ctx context.Context, common commandContext, vm *instanceSubmission) ([]byte, error) {
	// The original reservation may acquire precisely the original VM as user.
	raw, err := p.owner.store.read.readOriginalAddress(ctx, common, p.addressTarget.Region, p.addressSubmission.addressID)
	if err != nil {
		return nil, err
	}
	var address provisionedAddressReadback
	var op addressSubmissionWire
	if decodeNetworkProviderJSON(raw, &address) != nil || json.Unmarshal(p.addressOperation, &op) != nil {
		return nil, errInstanceInsert
	}
	normalized := bytes.Clone(raw)
	if vm != nil {
		if address.Status != "IN_USE" || len(address.Users) != 1 || !computeSelfLinkMatches(address.Users[0], "projects/"+vm.target.Project+"/zones/"+vm.target.Zone+"/instances/"+vm.instanceName) {
			return nil, errInstanceInsert
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil {
			return nil, errInstanceInsert
		}
		fields["status"] = json.RawMessage(`"RESERVED"`)
		delete(fields, "users")
		normalized, _ = json.Marshal(fields)
	}
	if _, err := matchProvisionedAddress(normalized, p.addressSubmission, op); err != nil {
		return nil, err
	}
	return raw, nil
}

func (p *approvedPrivateNetwork) instanceDiskDependency(ctx context.Context, common commandContext, kind string, vm *instanceSubmission) ([]byte, error) {
	original, ok := p.disks[kind]
	if !ok {
		return nil, errInstanceInsert
	}
	var saved struct{ Disk json.RawMessage }
	var disk provisionedDiskWire
	var body provisionedDiskBody
	if json.Unmarshal(original.observation.disk.JSON(), &saved) != nil || json.Unmarshal(saved.Disk, &disk) != nil || json.Unmarshal(original.request.Body, &body) != nil {
		return nil, errInstanceInsert
	}
	created, err := time.Parse(time.RFC3339Nano, disk.Created)
	if err != nil {
		return nil, errInstanceInsert
	}
	identity := ComputeIdentity{Name: disk.Name, ID: disk.ID, CreatedAt: created}
	c := p.owner.store.read
	operation, err := c.readZonalDiskOperation(ctx, common, original.submission.operationName)
	attempt := diskInsertAttempt{Account: common.account, Request: original.request, Disk: identity, OperationID: original.submission.operationID, OperationName: original.submission.operationName, RequestID: original.submission.target.RequestID, DispatchedAt: original.submission.dispatchedAt}
	canonical, parseErr := parseDiskInsertion(operation, attempt, c.clock().UTC())
	if err != nil || parseErr != nil || !bytes.Equal(canonical, original.observation.operation) {
		return nil, errInstanceInsert
	}
	raw, err := c.readOriginalDisk(ctx, common, common.zone, identity.ID)
	if err != nil {
		return nil, err
	}
	normalized := bytes.Clone(raw)
	if vm != nil {
		var current provisionedDiskWire
		if decodeNetworkProviderJSON(raw, &current) != nil || len(current.Users) != 1 || !computeSelfLinkMatches(current.Users[0], "projects/"+vm.target.Project+"/zones/"+vm.target.Zone+"/instances/"+vm.instanceName) {
			return nil, errInstanceInsert
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil {
			return nil, errInstanceInsert
		}
		delete(fields, "users")
		normalized, _ = json.Marshal(fields)
	}
	profile, err := matchProvisionedDisk(normalized, original.request, identity, body)
	if err != nil || !bytes.Equal(profile, saved.Disk) {
		return nil, errInstanceInsert
	}
	return raw, nil
}

func (p *approvedPrivateNetwork) instanceAbsent(ctx context.Context, common commandContext) error {
	var body instanceExpectedBody
	if json.Unmarshal(p.instanceTarget.Body, &body) != nil {
		return errInstanceInsert
	}
	if err := p.owner.store.read.requireInstanceAbsence(ctx, common, body.Name); err != nil {
		return err
	}

	var wire struct {
		PricingShape *observation.MachineType `json:"pricingShape"`
	}
	if json.Unmarshal(p.plan.JSON(), &wire) != nil || wire.PricingShape == nil {
		return errInstanceInsert
	}
	machines, err := p.owner.store.read.readMachineTypes(ctx, common)
	if err != nil {
		return err
	}
	count := 0
	for _, m := range machines {
		if strings.HasSuffix(body.MachineType, "/"+m.Name) {
			if m != *wire.PricingShape {
				return errInstanceInsert
			}
			count++
		}
	}
	if count != 1 {
		return errInstanceInsert
	}
	return nil
}

// Attaching the first VM may allocate AUTO NAT addresses. Preserve their live
// inventory in the VM receipt, while requiring the original router/network
// profiles and project identity to remain exactly unchanged.
func (p *approvedPrivateNetwork) instanceAncestors(ctx context.Context, vm *instanceSubmission) ([]byte, error) {
	if vm == nil {
		return p.addressDependencies(ctx, p.until)
	}
	current, err := p.verifyRouterReadback(ctx, p.routerSubmission, p.routerOperation)
	if err != nil {
		return nil, err
	}
	var original, observed struct {
		Router, NATIPs, Dependencies json.RawMessage
		ProjectNumber                string
	}
	if json.Unmarshal(p.routerReadback, &original) != nil || json.Unmarshal(current, &observed) != nil || !bytes.Equal(original.Router, observed.Router) || !bytes.Equal(original.Dependencies, observed.Dependencies) || original.ProjectNumber != observed.ProjectNumber {
		return nil, errInstanceInsert
	}
	var allocation routerNATIPInfo
	if json.Unmarshal(observed.NATIPs, &allocation) != nil || len(allocation.Result) != 1 || int64(len(allocation.Result[0].Mappings)) > p.owner.storage.gate.parts.NAT.usage.ExternalIPs {
		return nil, errInstanceInsert
	}
	return current, nil
}

func (c *ReadClient) requireInstanceAbsence(ctx context.Context, common commandContext, name string) error {
	reads := []func() ([]byte, error){
		func() ([]byte, error) { return c.readInstanceAbsence(ctx, common, name) },
		func() ([]byte, error) {
			return c.run(ctx, "VM absence", globalArguments(common, "compute", "operations", "list", "--zones="+common.zone, "--filter=targetLink=https://www.googleapis.com/compute/v1/projects/"+common.project+"/zones/"+common.zone+"/instances/"+name+" AND status!=DONE", "--format=json(id,status)"))
		},
	}
	for _, read := range reads {
		raw, err := read()
		var items []json.RawMessage
		if err != nil || decodeProviderJSON(raw, &items, false) != nil || items == nil || len(items) != 0 {
			return errInstanceInsert
		}
	}
	return nil
}
