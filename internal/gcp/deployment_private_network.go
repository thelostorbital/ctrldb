// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// One ordered network/subnet attempt, bound to original storage, acquisition and
// policy generations. Serialized receipts cannot reconstruct this provider.
type approvedPrivateNetwork struct {
	// checks reuses recent verified dependency observations.
	checks                            dependencyChecks
	hostInstaller                     *deploymentHostInstaller
	hostVolume                        *deploymentHostVolume
	hostEnrollment                    *deploymentHostEnrollment
	hostRuntime                       *deploymentHostRuntime
	escrow                            *deploymentEscrowStage
	hostSession                       *deploymentHostSession
	backup                            *deploymentBackupStage
	hostAccess                        *deploymentHostAccessStage
	hostMetrics                       *deploymentHostAccessStage
	metricsPolicyVerified             bool
	closing                           bool
	monitoringStarted                 bool
	servicesStarted, servicesVerified bool
	drStarted                         bool
	// drDelegation is the transfer agent member delegated on the transfer
	// identity once the DR copy is created; later identity readbacks expect it.
	drDelegation                          string
	applicationFirewallStarted            bool
	hostVM                                control.DeploymentInstanceEvidence
	instanceStarted                       bool
	instanceDisks                         control.DeploymentDiskEvidence
	instanceTarget                        sdkInstanceInsertTarget
	instanceRequest                       provision.InstanceCreationRequest
	instancePreparation, instanceResponse []byte
	instanceSubmission                    instanceSubmission
	instanceObservation                   instanceInsertionObservation

	disksStarted                          bool
	diskFirewall                          control.DeploymentAdminFirewallEvidence
	diskBoot                              control.DeploymentDiskEvidence
	diskStage                             *deploymentDiskStage
	disks                                 map[string]deploymentDiskResult
	firewallStarted                       bool
	firewallPrior                         control.DeploymentIdentityEvidence
	firewallTarget                        sdkFirewallInsertTarget
	firewallPreparation, firewallResponse []byte
	firewallSubmission                    firewallSubmission
	firewallOperation, firewallReadback   []byte
	mu                                    sync.Mutex
	owner                                 *approvedDeploymentOwnership
	policy                                *deploymentPolicyStore
	seeds                                 []control.SeedOutcome
	plan                                  provision.Plan
	phase                                 string
	stage                                 string
	failed                                bool
	until                                 time.Time
	network                               plannedNetworkPreparation
	networkReply                          []byte
	parent                                networkSubmission
	parentProof                           []byte
	subnetTarget                          sdkSubnetInsertTarget
	subnet                                subnetPreparation
	subnetReceipt                         []byte
	subnetReply                           []byte
	subnetKind                            string
	primary                               subnetParentAttachment
	primaryBaseline                       submittedSubnetRouteBaseline
	restore                               subnetParentAttachment
	routerTarget                          sdkRouterInsertTarget
	routerPreparation, routerResponse     []byte
	routerParents                         control.DeploymentPrivateNetworkEvidence
	addressTarget                         sdkAddressInsertTarget
	addressPreparation, addressResponse   []byte
	addressRouter                         control.DeploymentRouterEvidence
	identityTarget                        sdkIdentityInsertTarget
	identityPreparation, identityResponse []byte
	identities                            map[string]provisionedIdentityWire
	identityTargets                       map[string]sdkIdentityInsertTarget
	identityPrior                         control.DeploymentIdentityEvidence
	identityAddress                       control.DeploymentAddressEvidence
	addressSubmission                     addressSubmission
	addressOperation, addressReadback     []byte
	routerSubmission                      routerSubmission
	routerOperation, routerReadback       []byte
	children                              []subnetParentAttachment
	// recovery is set once a lost environment's reviewed backup is copied.
	recovery *environmentRecovery
}

func (p *approvedPrivateNetwork) poison(err *error) {
	if *err != nil {
		p.failed = true
	}
}

func (p *approvedPrivateNetwork) matches(r provision.NetworkCreationRequest, kind string, at time.Time) bool {
	if r.ResourceID != kind {
		return false
	}
	requests, err := p.plan.NetworkRequests(at)
	if kind == "host-identity" || kind == "transfer-identity" {
		requests, err = p.plan.IdentityRequests(at)
	}
	if err != nil {
		return false
	}
	want, _ := json.Marshal(r)
	for _, candidate := range requests {
		if candidate.ResourceID == kind {
			actual, _ := json.Marshal(candidate)
			return bytes.Equal(want, actual)
		}
	}
	return false
}

// Check the original pair and preserve the cost/ownership admission separately
// from the existing provider preparation format consumed by lineage readers.
func (p *approvedPrivateNetwork) admit(ctx context.Context, scope control.DeploymentOwnershipScope, r provision.NetworkCreationRequest, id string, evidence control.OwnershipEvidence) (time.Time, error) {
	g := p.owner.storage.gate
	started := g.read.clock().UTC()
	if p.failed || scope != g.approval.Scope() || !diskInsertRequestID.MatchString(id) || !p.matches(r, r.ResourceID, started) {
		return time.Time{}, errNetworkInsert
	}
	return p.admitResource(ctx, scope, r.ResourceID, id, r, evidence)
}

// Both network and disk callers validate their exact typed review before this
// shared cost/policy admission. This helper alone grants no resource authority.
func (p *approvedPrivateNetwork) admitResource(ctx context.Context, scope control.DeploymentOwnershipScope, kind, id string, request any, evidence control.OwnershipEvidence) (time.Time, error) {
	g := p.owner.storage.gate
	if p.failed || scope != g.approval.Scope() || !diskInsertRequestID.MatchString(id) {
		return time.Time{}, errNetworkInsert
	}
	p.stage = kind + " cost admission"
	cost, until, err := p.owner.revalidatePolicySeeds(ctx, g.approval, evidence, p.policy.estimate, true, func(step string) {
		p.stage = kind + " cost admission: " + step
	})
	if err != nil {
		return time.Time{}, err
	}
	// The stage's evidence window starts once its cost admission is complete
	// (owner decision D7, 3 Dec 2026); the admission's own expiry still bounds it.
	if bound := g.read.clock().UTC().Add(g.read.evidenceTTL); bound.Before(until) {
		until = bound
	}
	// This operation created both policy seeds and verified their exact
	// readback; the continuously held lock excludes any other writer. Record
	// those verified objects instead of reading them again for every stage
	// (owner decision D7, 3 Dec 2026).
	p.stage = kind + " original policy record"
	if len(p.seeds) != len(p.policy.seeds) {
		return time.Time{}, errNetworkInsert
	}
	type policyRecord struct {
		Name, ContentSHA256 string
		Descriptor          control.ObjectDescriptor
	}
	policies := make([]policyRecord, 0, len(p.seeds))
	for i, seed := range p.seeds {
		if seed.Preexisting || seed.Name.String() != p.policy.seeds[i].Name.String() {
			return time.Time{}, errNetworkInsert
		}
		policies = append(policies, policyRecord{seed.Name.String(), backupHash(p.policy.seeds[i].Content), seed.Descriptor})
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.current(ctx, g.approval) || !g.last.Before(until) {
		return time.Time{}, errNetworkInsert
	}
	schema := "DeploymentNetworkStageAdmissionV1"
	if kind == "boot-disk" || kind == "data-disk" {
		schema = "DeploymentDiskStageAdmissionV1"
	}
	if err := g.journal.write(kind+"-admission", struct {
		Schema, RequestID string
		Scope             control.DeploymentOwnershipScope
		Request           any
		Cost              json.RawMessage
		PolicySeeds       []policyRecord
		ValidUntil        time.Time
	}{schema, id, scope, request, cost, policies, until}); err != nil {
		return time.Time{}, err
	}
	return until, nil
}

// The continuous owner must still be current immediately before dispatch.
// Quotes, exact journal contents and the fixed preparation deadline cannot be
// refreshed or extended by this check. One cost revalidation, which itself
// observes ownership after its custody reads, starts from the binding's newest
// verified proof; dispatch then requires that the binding still holds a fresh
// verified proof (owner decision D7, 3 Dec 2026: one pre-dispatch check
// instead of ownership, cost, ownership).
func (p *approvedPrivateNetwork) current(ctx context.Context) bool {
	if p.failed || ctx == nil || ctx.Err() != nil {
		return false
	}
	g := p.owner.storage.gate
	evidence, ok := p.owner.binding.Newest()
	if !ok {
		return false
	}
	if _, _, err := p.owner.revalidatePolicySeeds(ctx, g.approval, evidence, p.policy.estimate, false, nil); err != nil {
		return false
	}
	evidence, ok = p.owner.binding.Newest()
	at := g.read.clock().UTC()
	return ok && at.Before(p.until) && evidence.FreshAt(at) && ctx.Err() == nil
}

func (p *approvedPrivateNetwork) RevalidateNetwork(ctx context.Context, scope control.DeploymentOwnershipScope, r provision.NetworkCreationRequest, id string, evidence control.OwnershipEvidence) (raw []byte, until time.Time, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	if p.phase != "" || !p.servicesVerified || r.ResourceID != "network" {
		return nil, time.Time{}, errNetworkInsert
	}
	until, err = p.admit(ctx, scope, r, id, evidence)
	if err != nil {
		return nil, time.Time{}, err
	}
	p.stage = "network permission and absence verification"
	p.network, err = p.owner.store.read.observePlannedNetworkPreparation(ctx, p.plan, id, until)
	if err != nil || p.network.permissions.projectNumber != p.owner.storage.gate.guard.ProjectNumber {
		return nil, time.Time{}, errNetworkInsert
	}
	p.until, p.phase = p.network.validUntil, "network-prepared"
	return p.network.JSON(), p.until, nil
}

func (p *approvedPrivateNetwork) InsertNetwork(ctx context.Context, r provision.NetworkCreationRequest, id string, preparation []byte) (raw []byte, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	if p.phase != "network-prepared" || id != p.network.target.RequestID || !bytes.Equal(preparation, p.network.document) || !p.matches(r, "network", p.owner.store.read.clock().UTC()) || !p.current(ctx) {
		return nil, errNetworkInsert
	}
	p.stage = "network insert"
	p.phase = "network-sent"
	raw, err = p.owner.store.read.googleIdentity.insertNetwork(ctx, p.network.target)
	if err != nil {
		err = errNetworkInsert
	}
	p.networkReply = bytes.Clone(raw)
	return raw, err
}

func (p *approvedPrivateNetwork) VerifyNetwork(ctx context.Context, r provision.NetworkCreationRequest, id string, preparation, response []byte, sent, received time.Time) (raw []byte, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	if p.failed || p.phase != "network-sent" || id != p.network.target.RequestID || !bytes.Equal(preparation, p.network.document) || !bytes.Equal(response, p.networkReply) || !p.matches(r, "network", p.owner.store.read.clock().UTC()) {
		return nil, errNetworkInsert
	}
	p.stage = "network original operation verification"
	raw, err = p.owner.store.read.verifyPlannedNetworkSubmission(ctx, p.plan, p.network, response, sent, received)
	if err != nil {
		return raw, err
	}
	p.parent, err = parseNetworkSubmission(response, p.network.target, sent, received)
	if err != nil {
		return raw, err
	}
	p.parentProof, p.phase = bytes.Clone(raw), "network-verified"
	return raw, nil
}

func (p *approvedPrivateNetwork) PrepareSubnet(ctx context.Context, scope control.DeploymentOwnershipScope, r provision.NetworkCreationRequest, id string, evidence control.OwnershipEvidence, parent control.DeploymentNetworkCreationEvidence) (raw []byte, until time.Time, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	if (p.phase != "network-verified" || r.ResourceID != "subnet") && (p.phase != "primary-verified" || r.ResourceID != "restore-subnet") {
		return nil, time.Time{}, errSubnetInsert
	}
	read := p.owner.store.read
	p.stage = "subnet original parent custody"
	original, proof, err := networkParentFromCreation(parent.JSON(), p.plan, scope, read.clock().UTC())
	proofJSON, _ := json.Marshal(proof)
	if err != nil || !bytes.Equal(original.response, p.parent.response) || !bytes.Equal(proofJSON, p.parentProof) {
		return nil, time.Time{}, errSubnetInsert
	}
	until, err = p.admit(ctx, scope, r, id, evidence)
	if err != nil {
		return nil, time.Time{}, err
	}
	p.stage = "subnet permissions and parent verification"
	p.children = nil
	if r.ResourceID == "restore-subnet" {
		// Refresh the original primary child, never discover or adopt one by
		// name. Its original route and complete profile must be unchanged.
		p.stage = "restore subnet primary readback"
		fresh, refreshErr := read.observeSubmittedSubnet(ctx, p.primary.submission, p.primaryBaseline)
		if refreshErr != nil {
			return nil, time.Time{}, errSubnetInsert
		}
		p.stage = "restore subnet primary identity comparison"
		if fresh.route != p.primary.proof.route || !bytes.Equal(fresh.subnet, p.primary.proof.subnet) || !bytes.Equal(fresh.operation, p.primary.proof.operation) || !bytes.Equal(fresh.parent, p.primary.proof.parent) {
			return nil, time.Time{}, errSubnetInsert
		}
		p.primary.proof = fresh
		p.children = []subnetParentAttachment{p.primary}
		p.stage = "restore subnet planned preparation"
		p.subnetTarget, p.subnet, err = read.observePlannedSubnetPreparation(ctx, p.plan, r.ResourceID, p.parent, p.children, id, until)
		if err == nil {
			p.stage = "restore subnet primary operation decoding"
			var operation subnetSubmissionWire
			if json.Unmarshal(fresh.operation, &operation) != nil {
				return nil, time.Time{}, errSubnetInsert
			}
			p.stage = "restore subnet primary route comparison"
			route, routeErr := parseSubnetRouteDelta(p.subnet.baseline.routes, p.primaryBaseline.routes, p.primary.submission.target, p.primary.submission.dispatchedAt, operation.EndTime)
			if routeErr != nil || route != fresh.route {
				return nil, time.Time{}, errSubnetInsert
			}
		}
	} else {
		p.stage = "primary subnet planned preparation"
		p.subnetTarget, p.subnet, err = read.observeDeploymentSubnetPreparation(ctx, p.plan, scope, parent, id, until)
	}
	if err != nil {
		return nil, time.Time{}, errSubnetInsert
	}
	p.stage = "subnet preparation project identity"
	if p.subnet.baseline.projectNumber != p.owner.storage.gate.guard.ProjectNumber {
		return nil, time.Time{}, errSubnetInsert
	}
	p.stage = "subnet preparation receipt encoding"
	p.subnetReceipt, err = encodeSubnetPreparationReceipt(p.plan, r.ResourceID, p.subnetTarget, p.parent, p.children, p.subnet, read.clock().UTC())
	if err != nil {
		return nil, time.Time{}, err
	}
	p.until, p.phase, p.subnetKind = p.subnet.baseline.validUntil, "subnet-prepared", r.ResourceID
	return bytes.Clone(p.subnetReceipt), p.until, nil
}

func (p *approvedPrivateNetwork) InsertSubnet(ctx context.Context, r provision.NetworkCreationRequest, id string, preparation []byte) (raw []byte, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	if p.phase != "subnet-prepared" || id != p.subnetTarget.RequestID || !bytes.Equal(preparation, p.subnetReceipt) || !p.matches(r, p.subnetKind, p.owner.store.read.clock().UTC()) || !p.current(ctx) {
		return nil, errSubnetInsert
	}
	p.stage = "subnet insert"
	p.phase = "subnet-sent"
	raw, err = p.owner.store.read.googleIdentity.insertSubnet(ctx, p.subnetTarget)
	if err != nil {
		err = errSubnetInsert
	}
	p.subnetReply = bytes.Clone(raw)
	return raw, err
}

func (p *approvedPrivateNetwork) VerifySubnet(ctx context.Context, r provision.NetworkCreationRequest, id string, preparation, response []byte, sent, received time.Time) (raw []byte, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	if p.failed || p.phase != "subnet-sent" || id != p.subnetTarget.RequestID || !bytes.Equal(preparation, p.subnetReceipt) || !bytes.Equal(response, p.subnetReply) || !p.matches(r, p.subnetKind, p.owner.store.read.clock().UTC()) {
		return nil, errSubnetInsert
	}
	p.stage = "subnet original operation verification"
	raw, err = p.owner.store.read.verifyPlannedSubnetSubmission(ctx, p.plan, p.subnetKind, p.parent, p.children, p.subnetTarget, preparation, response, sent, received)
	if err == nil {
		var proof plannedSubnetVerification
		if !canonicalDeploymentRecord(raw, &proof) {
			return raw, errSubnetInsert
		}
		submission, parseErr := parseSubnetSubmission(response, p.subnetTarget, sent, received)
		if parseErr != nil {
			return raw, parseErr
		}
		child := subnetParentAttachment{submission, subnetSubmissionReadback{operation: bytes.Clone(proof.Operation), subnet: bytes.Clone(proof.Subnet), parent: bytes.Clone(proof.Parent), route: proof.Route, projectNumber: proof.ProjectNumber, observedAt: proof.ObservedAt, validUntil: proof.ValidUntil}}
		if p.subnetKind == "subnet" {
			p.primary = child
			p.primaryBaseline = p.subnet.baseline
			p.phase = "primary-verified"
		} else {
			p.restore = child
			p.phase = "complete"
		}
	}
	return raw, err
}

// Extend the original storage/ownership workflow: seed policies, then create
// the exact private parent, primary subnet and restore subnet. Any failure preserves remote
// ownership and all original operation records; it stops only local renewal.
func (o *approvedDeploymentOwnership) createPrivateNetwork(ctx context.Context) (control.DeploymentPrivateNetworkEvidence, []byte, error) {
	result, _, _, response, err := o.createNetworking(ctx, false)
	return result, response, err
}

type approvedDeploymentPrerequisites struct {
	HostInstallation, HostVolume, HostRuntime, HostEnrollment []byte
	HostReadRole, HostReadBinding                             control.DeploymentHostAccessEvidence
	BootstrapObject                                           control.DeploymentHostAccessEvidence
	Escrow                                                    control.DeploymentEscrowEvidence
	BackupStorage                                             control.DeploymentBackupStorageEvidence
	HostMetrics                                               control.DeploymentHostMetricsEvidence
	Instance                                                  control.DeploymentInstanceEvidence
	BootDisk, DataDisk                                        control.DeploymentDiskEvidence
	Firewall                                                  control.DeploymentAdminFirewallEvidence
	Network                                                   control.DeploymentPrivateNetworkEvidence
	Router                                                    control.DeploymentRouterEvidence
	Address                                                   control.DeploymentAddressEvidence
	Host, Transfer                                            control.DeploymentIdentityEvidence
	provider                                                  *approvedPrivateNetwork
}

func (o *approvedDeploymentOwnership) createNetworking(ctx context.Context, egress bool) (control.DeploymentPrivateNetworkEvidence, control.DeploymentRouterEvidence, control.DeploymentAddressEvidence, []byte, error) {
	result, response, err := o.createPrerequisites(ctx, egress, false)
	return result.Network, result.Router, result.Address, response, err
}
func (o *approvedDeploymentOwnership) createPrerequisites(ctx context.Context, egress, identities bool) (result approvedDeploymentPrerequisites, response []byte, err error) {
	if o == nil || o.store == nil || o.manager == nil || o.storage.gate == nil || (identities && !egress) {
		return result, nil, errNetworkInsert
	}
	defer func() {
		if err != nil {
			_ = o.manager.Stop(context.Background())
		}
	}()
	seeds, err := o.createPolicySeeds(ctx)
	if err != nil {
		return result, nil, err
	}
	g := o.storage.gate
	plan, err := provision.Parse(g.approval.PlanJSON())
	if err != nil || len(seeds) != 2 {
		return result, nil, errNetworkInsert
	}
	// The approved seed generator is authoritative; the original component
	// review supplies the estimate, and admission compares it again before write.
	g.mu.Lock()
	review, reviewErr := g.parts.ReviewApproval(g.approval, g.seconds, g.read.clock().UTC())
	g.mu.Unlock()
	var cost struct {
		Forecast struct{ SubtotalMicros int64 }
	}
	if reviewErr != nil || json.Unmarshal(review, &cost) != nil {
		return result, nil, errNetworkInsert
	}
	policy, err := newDeploymentPolicyStore(o.store, g.estimate)
	if err != nil {
		return result, nil, err
	}
	provider := &approvedPrivateNetwork{owner: o, policy: policy, seeds: seeds, plan: plan}
	if _, err = provider.enableDeploymentServices(ctx); err != nil {
		return result, nil, err
	}
	result.Network, response, err = control.CreateDeploymentPrivateNetwork(ctx, control.DeploymentPrivateNetworkOptions{Owner: o.binding, Approval: g.approval, Provider: provider, Directory: g.journal.directory, Clock: g.read.clock})
	if err == nil && egress {
		provider.routerParents = result.Network
		result.Router, response, err = control.CreateDeploymentRouter(ctx, control.DeploymentRouterOptions{Owner: o.binding, Approval: g.approval, Provider: provider, Directory: g.journal.directory, Clock: g.read.clock}, result.Network)
	}
	if err == nil && egress {
		provider.addressRouter = result.Router
		result.Address, response, err = control.CreateDeploymentAddress(ctx, control.DeploymentRouterOptions{Owner: o.binding, Approval: g.approval, Provider: provider, Directory: g.journal.directory, Clock: g.read.clock}, result.Network, result.Router)
	}
	if err == nil && identities {
		provider.identityAddress = result.Address
		options := control.DeploymentRouterOptions{Owner: o.binding, Approval: g.approval, Provider: provider, Directory: g.journal.directory, Clock: g.read.clock}
		result.Host, response, err = control.CreateDeploymentHostIdentity(ctx, options, result.Network, result.Address)
		if err == nil {
			provider.identityPrior = result.Host
			result.Transfer, response, err = control.CreateDeploymentTransferIdentity(ctx, options, result.Network, result.Host)
		}
	}
	result.provider = provider
	if err != nil {
		err = fmt.Errorf("%w; %s", err, provider.stage)
	}
	return result, response, err
}

func (p *approvedPrivateNetwork) PrepareDeploymentResource(ctx context.Context, s control.DeploymentOwnershipScope, r provision.NetworkCreationRequest, id string, e control.OwnershipEvidence, n control.DeploymentPrivateNetworkEvidence) ([]byte, time.Time, error) {
	if accessSecretKind(r.ResourceID) || accessBindingKind(r.ResourceID) {
		return p.PrepareEscrow(ctx, s, r, id, e, n)
	}
	switch r.ResourceID {
	case "backup-tag-key", "backup-tag-home", "backup-tag-dr", "backup", "dr-backup", "backup-iam", "dr-backup-iam", "backup-tag-binding", "dr-backup-tag-binding", "backup-deny", "dr-backup-deny":
		return p.PrepareBackupStorage(ctx, s, r, id, e, n)
	case "escrow-writer", "escrow-root", "escrow-root-binding", "escrow-pbm", "escrow-pbm-binding", "escrow-keyfile", "escrow-keyfile-binding", "escrow-cakey", "escrow-cakey-binding":
		return p.PrepareEscrow(ctx, s, r, id, e, n)
	case "bootstrap-object":
		return p.PrepareBootstrapObject(ctx, s, r, id, e, n)
	case "host-read-role", "host-read-binding":
		return p.PrepareHostAccess(ctx, s, r, id, e, n)
	case "host-metrics-role", "host-metrics-binding":
		return p.PrepareHostMetrics(ctx, s, r, id, e, n)
	case "instance":
		return p.PrepareInstance(ctx, s, r, id, e, n)
	case "admin-firewall":
		return p.PrepareFirewall(ctx, s, r, id, e, n)
	case "router":
		return p.PrepareRouter(ctx, s, r, id, e, n)
	case "address":
		return p.PrepareAddress(ctx, s, r, id, e, n)
	case "host-identity", "transfer-identity":
		return p.PrepareIdentity(ctx, s, r, id, e, n)
	}
	return nil, time.Time{}, errNetworkInsert
}
func (p *approvedPrivateNetwork) InsertDeploymentResource(ctx context.Context, r provision.NetworkCreationRequest, id string, b []byte) ([]byte, error) {
	if accessSecretKind(r.ResourceID) || accessBindingKind(r.ResourceID) {
		return p.InsertEscrow(ctx, r, id, b)
	}
	switch r.ResourceID {
	case "backup-tag-key", "backup-tag-home", "backup-tag-dr", "backup", "dr-backup", "backup-iam", "dr-backup-iam", "backup-tag-binding", "dr-backup-tag-binding", "backup-deny", "dr-backup-deny":
		return p.InsertBackupStorage(ctx, r, id, b)
	case "escrow-writer", "escrow-root", "escrow-root-binding", "escrow-pbm", "escrow-pbm-binding", "escrow-keyfile", "escrow-keyfile-binding", "escrow-cakey", "escrow-cakey-binding":
		return p.InsertEscrow(ctx, r, id, b)
	case "bootstrap-object":
		return p.InsertBootstrapObject(ctx, r, id, b)
	case "host-read-role", "host-read-binding":
		return p.InsertHostAccess(ctx, r, id, b)
	case "host-metrics-role", "host-metrics-binding":
		return p.InsertHostMetrics(ctx, r, id, b)
	case "instance":
		return p.InsertInstance(ctx, r, id, b)
	case "admin-firewall":
		return p.InsertFirewall(ctx, r, id, b)
	case "router":
		return p.InsertRouter(ctx, r, id, b)
	case "address":
		return p.InsertAddress(ctx, r, id, b)
	case "host-identity", "transfer-identity":
		return p.InsertIdentity(ctx, r, id, b)
	}
	return nil, errNetworkInsert
}

// openVerification renews the stage window for a read-only verification:
// fresh evidence for at most the evidence lifetime, within consent. The
// caller holds p.mu.
func (p *approvedPrivateNetwork) openVerification() {
	c := p.owner.store.read
	until := c.clock().UTC().Add(c.evidenceTTL)
	if approval := p.owner.storage.gate.approval.ValidUntil(); approval.Before(until) {
		until = approval
	}
	if until.After(p.until) {
		p.until = until
	}
}

func (p *approvedPrivateNetwork) VerifyDeploymentResource(ctx context.Context, r provision.NetworkCreationRequest, id string, b, v []byte, s, e time.Time) ([]byte, error) {
	p.mu.Lock()
	if !p.failed {
		p.openVerification()
	}
	p.mu.Unlock()
	if accessSecretKind(r.ResourceID) || accessBindingKind(r.ResourceID) {
		return p.VerifyEscrow(ctx, r, id, b, v, s, e)
	}
	switch r.ResourceID {
	case "backup-tag-key", "backup-tag-home", "backup-tag-dr", "backup", "dr-backup", "backup-iam", "dr-backup-iam", "backup-tag-binding", "dr-backup-tag-binding", "backup-deny", "dr-backup-deny":
		return p.VerifyBackupStorage(ctx, r, id, b, v, s, e)
	case "escrow-writer", "escrow-root", "escrow-root-binding", "escrow-pbm", "escrow-pbm-binding", "escrow-keyfile", "escrow-keyfile-binding", "escrow-cakey", "escrow-cakey-binding":
		return p.VerifyEscrow(ctx, r, id, b, v, s, e)
	case "bootstrap-object":
		return p.VerifyBootstrapObject(ctx, r, id, b, v, s, e)
	case "host-read-role", "host-read-binding":
		return p.VerifyHostAccess(ctx, r, id, b, v, s, e)
	case "host-metrics-role", "host-metrics-binding":
		return p.VerifyHostMetrics(ctx, r, id, b, v, s, e)
	case "instance":
		return p.VerifyInstance(ctx, r, id, b, v, s, e)
	case "admin-firewall":
		return p.VerifyFirewall(ctx, r, id, b, v, s, e)
	case "router":
		return p.VerifyRouter(ctx, r, id, b, v, s, e)
	case "address":
		return p.VerifyAddress(ctx, r, id, b, v, s, e)
	case "host-identity", "transfer-identity":
		return p.VerifyIdentity(ctx, r, id, b, v, s, e)
	}
	return nil, errNetworkInsert
}
