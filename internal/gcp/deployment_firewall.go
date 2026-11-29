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

// Continue from the original account pair in the same process and under the
// same continuous owner. Stored JSON cannot recreate any of these handles.
func (r *approvedDeploymentPrerequisites) createAdminFirewall(ctx context.Context) (response []byte, err error) {
	if ctx == nil || ctx.Err() != nil || r == nil || r.provider == nil || len(r.Host.JSON()) == 0 || len(r.Transfer.JSON()) == 0 {
		return nil, errFirewallInsert
	}
	p := r.provider
	p.mu.Lock()
	if p.firewallStarted || p.failed || p.phase != "transfer-identity-verified" {
		p.mu.Unlock()
		return nil, errFirewallInsert
	}
	p.firewallStarted = true
	p.firewallPrior = r.Transfer
	p.mu.Unlock()
	defer func() {
		if err != nil {
			_ = p.owner.manager.Stop(context.Background())
			err = fmt.Errorf("%w; %s", err, p.stage)
		}
	}()
	g := p.owner.storage.gate
	r.Firewall, response, err = control.CreateDeploymentAdminFirewall(ctx, control.DeploymentRouterOptions{Owner: p.owner.binding, Approval: g.approval, Provider: p, Directory: g.journal.directory, Clock: g.read.clock}, r.Network, r.Transfer)
	return response, err
}

func (p *approvedPrivateNetwork) firewallDependenciesUncached(ctx context.Context) ([]byte, error) {
	if len(p.firewallPrior.JSON()) == 0 {
		return nil, errFirewallInsert
	}
	// This checks the original address, router, both subnets, routes and host.
	ancestors, err := p.identityDependencies(ctx, "transfer-identity")
	if err != nil {
		return nil, err
	}
	original, ok := p.identities["transfer-identity"]
	target, found := p.identityTargets["transfer-identity"]
	if !ok || !found {
		return nil, errFirewallInsert
	}
	transfer, err := p.readIdentityIncarnation(ctx, target, original)
	if err != nil || len(p.firewallPrior.JSON()) == 0 {
		return nil, errFirewallInsert
	}
	return json.Marshal(struct{ Ancestors, Transfer json.RawMessage }{ancestors, transfer})
}

func (p *approvedPrivateNetwork) PrepareFirewall(ctx context.Context, scope control.DeploymentOwnershipScope, r provision.ResourceCreationRequest, id string, e control.OwnershipEvidence, parents control.DeploymentPrivateNetworkEvidence) (raw []byte, until time.Time, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	if p.phase != "transfer-identity-verified" || r.ResourceID != "admin-firewall" || len(parents.JSON()) == 0 || !bytes.Equal(parents.JSON(), p.routerParents.JSON()) {
		return nil, time.Time{}, errFirewallInsert
	}
	until, err = p.admit(ctx, scope, r, id, e)
	if err != nil {
		return nil, time.Time{}, err
	}
	p.until = until
	target := sdkFirewallInsertTarget{scope.Account, scope.Project, id, p.parent.networkID, bytes.Clone(r.Body)}
	var body provisionedFirewallBody
	if !target.valid() || json.Unmarshal(r.Body, &body) != nil || body.Network != "projects/"+scope.Project+"/global/networks/"+p.parent.networkName || body.TargetServiceAccounts[0] != p.identities["host-identity"].Email {
		return nil, time.Time{}, errFirewallInsert
	}
	p.stage = "admin firewall original dependencies"
	before, err := p.firewallDependencies(ctx)
	if err != nil {
		return nil, time.Time{}, err
	}
	c := p.owner.store.read
	common, _, err := c.readSDKIdentity(ctx, p.owner.store.runtime, commandContext{account: scope.Account, project: scope.Project})
	if err != nil || common.projectNumber != p.owner.storage.gate.guard.ProjectNumber {
		return nil, time.Time{}, errFirewallInsert
	}
	reader, err := c.prepareBackupAccessReader(ctx, common)
	if err != nil {
		return nil, time.Time{}, err
	}
	probes := []IAMProbe{
		{StepID: "admin-firewall", Principal: scope.Account, Permission: "compute.firewalls.create", FullResourceName: "//cloudresourcemanager.googleapis.com/projects/" + scope.Project, ResourceName: "projects/" + scope.Project + "/global/firewalls/" + body.Name, ResourceService: "compute.googleapis.com", ResourceType: "compute.googleapis.com/Firewall"},
		{StepID: "admin-firewall", Principal: scope.Account, Permission: "compute.networks.updatePolicy", FullResourceName: "//compute.googleapis.com/projects/" + scope.Project + "/global/networks/" + target.NetworkID, ResourceName: "projects/" + scope.Project + "/global/networks/" + target.NetworkID, ResourceService: "compute.googleapis.com", ResourceType: "compute.googleapis.com/Network"},
	}
	var previous []byte
	for pass := 0; pass < 2; pass++ {
		p.stage = "admin firewall current permissions and absence"
		decisions := []json.RawMessage{}
		for _, probe := range probes {
			decision, readErr := reader.readDecision(ctx, backupAccessProbe{Probe: probe, Expectation: backupAccessGranted})
			if readErr != nil {
				return nil, time.Time{}, readErr
			}
			encoded, _ := json.Marshal(decision)
			decisions = append(decisions, encoded)
		}
		permissions, _ := json.Marshal(decisions)
		if pass > 0 && !bytes.Equal(previous, permissions) {
			return nil, time.Time{}, errFirewallInsert
		}
		previous = permissions
		if err := c.requireAdministrativeFirewallAbsence(ctx, common, body.Name); err != nil {
			return nil, time.Time{}, err
		}

	}
	after, err := p.firewallDependencies(ctx)
	if err != nil || !bytes.Equal(before, after) || ctx.Err() != nil || !c.clock().UTC().Before(until) {
		return nil, time.Time{}, errFirewallInsert
	}
	raw, err = json.Marshal(struct {
		Schema                    string
		Scope                     control.DeploymentOwnershipScope
		Target                    sdkFirewallInsertTarget
		Dependencies, Permissions json.RawMessage
		ValidUntil                time.Time
	}{"DeploymentAdminFirewallPreparationV1", scope, target, after, previous, until})
	if err == nil {
		p.firewallTarget, p.firewallPreparation, p.phase = target, bytes.Clone(raw), "admin-firewall-prepared"
	}
	return raw, until, err
}
func (p *approvedPrivateNetwork) InsertFirewall(ctx context.Context, r provision.ResourceCreationRequest, id string, preparation []byte) (raw []byte, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	if p.phase != "admin-firewall-prepared" || id != p.firewallTarget.RequestID || !bytes.Equal(preparation, p.firewallPreparation) || !p.matches(r, "admin-firewall", p.owner.store.read.clock().UTC()) || len(p.firewallPrior.JSON()) == 0 || !p.current(ctx) {
		return nil, errFirewallInsert
	}
	p.phase, p.stage = "admin-firewall-sent", "admin firewall insert"
	if read := p.owner.store.read; read.googleIdentity != nil {
		t := p.firewallTarget
		if !t.valid() {
			return nil, errFirewallInsert
		}
		raw, err = read.googleIdentity.insertFirewall(ctx, t.Account, t.Project, t.RequestID, t.NetworkID, t.Body, "FirewallInsertFailureV1")
		if err != nil {
			err = errFirewallInsert
		}
	} else {
		raw, err = read.boundary.insertProvisionedFirewall(ctx, p.owner.store.runtime, p.firewallTarget)
	}
	p.firewallResponse = bytes.Clone(raw)
	return raw, err
}
func (p *approvedPrivateNetwork) VerifyFirewall(ctx context.Context, r provision.ResourceCreationRequest, id string, preparation, response []byte, sent, received time.Time) (raw []byte, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	defer func() {
		if err != nil && ctx != nil && ctx.Err() != nil {
			p.stage += ": observation context ended"
		}
	}()
	c := p.owner.store.read
	if p.failed || p.phase != "admin-firewall-sent" || id != p.firewallTarget.RequestID || !bytes.Equal(preparation, p.firewallPreparation) || !bytes.Equal(response, p.firewallResponse) || !p.matches(r, "admin-firewall", c.clock().UTC()) {
		return nil, errFirewallInsert
	}
	p.stage = "admin firewall original response"
	submission, err := parseFirewallSubmission(response, p.firewallTarget, sent, received)
	if err != nil {
		return nil, err
	}
	p.stage = "admin firewall original operation"
	operation, err := c.waitOriginalFirewallOperation(ctx, submission, p.owner.storage.gate.guard.ProjectNumber, p.until, time.Second)
	if err != nil {
		return nil, err
	}
	partial, _ := json.Marshal(struct {
		Schema    string
		Operation json.RawMessage
	}{"DeploymentAdminFirewallOperationObservedV1", operation})
	p.stage = "admin firewall numeric readback"
	readback, err := p.verifyFirewallReadback(ctx, submission, operation)
	if err != nil {
		return partial, err
	}
	raw, err = json.Marshal(struct {
		Schema                            string
		Scope                             control.DeploymentOwnershipScope
		PreparationSHA256, ResponseSHA256 string
		Operation, Readback               json.RawMessage
		ObservedAt                        time.Time
	}{"DeploymentAdminFirewallVerifiedV1", p.owner.storage.gate.approval.Scope(), backupHash(preparation), backupHash(response), operation, readback, c.clock().UTC()})
	if err == nil {
		p.firewallSubmission, p.firewallOperation, p.firewallReadback = submission, bytes.Clone(operation), bytes.Clone(readback)
		p.phase, p.stage = "admin-firewall-verified", "admin firewall durable completion"
	}
	return raw, err
}
func (p *approvedPrivateNetwork) verifyFirewallReadback(ctx context.Context, s firewallSubmission, operation []byte) ([]byte, error) {
	c := p.owner.store.read
	common, _, err := c.readSDKIdentity(ctx, p.owner.store.runtime, commandContext{account: s.target.Account, project: s.target.Project})
	if err != nil || common.projectNumber != p.owner.storage.gate.guard.ProjectNumber {
		return nil, errFirewallInsert
	}
	var op networkSubmissionWire
	if json.Unmarshal(operation, &op) != nil || op.Status != "DONE" {
		return nil, errFirewallInsert
	}
	before, err := p.firewallDependencies(ctx)
	if err != nil {
		return nil, err
	}
	var previous []byte
	for pass := 0; pass < 2; pass++ {
		if ctx.Err() != nil || !c.clock().UTC().Before(p.until) {
			return nil, errFirewallInsert
		}
		raw, readErr := c.readOriginalFirewall(ctx, common, s.firewallID)
		if readErr != nil {
			return nil, readErr
		}
		current, readErr := matchProvisionedFirewall(raw, s, op)
		if readErr != nil || (pass > 0 && !bytes.Equal(previous, current)) {
			return nil, errFirewallInsert
		}
		previous = current
	}
	after, err := p.firewallDependencies(ctx)
	if err != nil || !bytes.Equal(before, after) || ctx.Err() != nil || !c.clock().UTC().Before(p.until) {
		return nil, errFirewallInsert
	}
	return json.Marshal(struct{ Firewall, Dependencies json.RawMessage }{previous, after})
}

// requireAdministrativeFirewallAbsence preserves the ordered resource and pending
// operation checks in each preparation pass. Any incomplete or nonempty read stops
// before preparation can authorize an insertion.
func (c *ReadClient) requireAdministrativeFirewallAbsence(ctx context.Context, common commandContext, name string) error {
	reads := []func() ([]byte, error){
		func() ([]byte, error) { return c.readAdministrativeFirewallAbsence(ctx, common, name) },
		func() ([]byte, error) {
			return c.readAdministrativeFirewallPending(ctx, common, name)
		},
	}
	for _, read := range reads {
		found, err := read()
		var items []json.RawMessage
		if err != nil || decodeProviderJSON(found, &items, false) != nil || items == nil || len(items) != 0 {
			return errFirewallInsert
		}
	}
	return nil
}
