// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

const provisionedIdentityFields = "--format=json(" + googleDeploymentIdentityProjection + ")"

func (p *approvedPrivateNetwork) identityDependenciesUncached(ctx context.Context, kind string) ([]byte, error) {
	if len(p.identityAddress.JSON()) == 0 || len(p.addressOperation) == 0 {
		return nil, errIdentityInsert
	}
	c := p.owner.store.read
	operation, err := c.waitOriginalAddressOperation(ctx, p.addressSubmission, p.owner.storage.gate.guard.ProjectNumber, p.until, time.Second)
	if err != nil || !bytes.Equal(operation, p.addressOperation) {
		return nil, errIdentityInsert
	}
	address, err := p.verifyAddressReadback(ctx, p.addressSubmission, operation)
	if err != nil || !bytes.Equal(address, p.addressReadback) {
		return nil, errIdentityInsert
	}
	var host json.RawMessage
	if kind == "transfer-identity" {
		if len(p.identityPrior.JSON()) == 0 {
			return nil, errIdentityInsert
		}
		original, ok := p.identities["host-identity"]
		if !ok {
			return nil, errIdentityInsert
		}
		target, ok := p.identityTargets["host-identity"]
		if !ok {
			return nil, errIdentityInsert
		}
		host, err = p.readIdentityIncarnation(ctx, target, original)
		if err != nil {
			return nil, err
		}
	}
	if len(p.identityAddress.JSON()) == 0 || ctx.Err() != nil || !c.clock().UTC().Before(p.until) {
		return nil, errIdentityInsert
	}
	return json.Marshal(struct{ Address, Host json.RawMessage }{address, host})
}

// Read the original numeric account, user-managed keys, and direct IAM policy.
// Scoped grants are a later step; creation accepts no direct bindings or keys.
func (p *approvedPrivateNetwork) readIdentityIncarnationUncached(ctx context.Context, target sdkIdentityInsertTarget, original provisionedIdentityWire) ([]byte, error) {
	c := p.owner.store.read
	common, _, err := c.readIdentity(ctx, commandContext{account: target.Account, project: target.Project})
	if err != nil || common.projectNumber != p.owner.storage.gate.guard.ProjectNumber {
		return nil, errIdentityInsert
	}
	var previous []byte
	for i := 0; i < 2; i++ {
		if ctx.Err() != nil || !c.clock().UTC().Before(p.until) {
			return nil, errIdentityInsert
		}
		raw, err := c.readDeploymentIdentityDocument(ctx, common, original.UniqueID, p.until)
		if err != nil {
			return nil, err
		}
		got, err := parseProvisionedIdentity(raw, target)
		if err != nil || got != original {
			return nil, errIdentityInsert
		}
		keys, err := c.readDeploymentIdentityKeys(ctx, common, original.UniqueID, p.until)
		var keyRows []iamKeyWire
		if err != nil || decodeNetworkProviderJSON(keys, &keyRows) != nil || keyRows == nil || len(keyRows) != 0 {
			return nil, errIdentityInsert
		}
		policy, err := c.readDeploymentIdentityPolicy(ctx, common, original.UniqueID, p.until)
		var wire iamPolicyWire
		if err != nil || decodeNetworkProviderJSON(policy, &wire) != nil || !backupAuditExactJSON(policy, "bindings etag version role members") || !p.identityBindingsReviewed(original, wire.Bindings) || !iamEtagPattern.MatchString(wire.Etag) || (wire.Version != 0 && wire.Version != 1 && wire.Version != 3) {
			return nil, errIdentityInsert
		}
		current, _ := json.Marshal(struct {
			Identity provisionedIdentityWire
			Keys     []iamKeyWire
			Policy   iamPolicyWire
		}{got, keyRows, wire})
		if i > 0 && !bytes.Equal(previous, current) {
			return nil, errIdentityInsert
		}
		previous = current
	}
	final, _, err := c.readIdentity(ctx, common)
	if err != nil || final != common || ctx.Err() != nil || !c.clock().UTC().Before(p.until) {
		return nil, errIdentityInsert
	}
	return previous, nil
}

func (p *approvedPrivateNetwork) PrepareIdentity(ctx context.Context, scope control.DeploymentOwnershipScope, r provision.ResourceCreationRequest, id string, e control.OwnershipEvidence, parents control.DeploymentPrivateNetworkEvidence) (raw []byte, until time.Time, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	defer func() {
		if err != nil && ctx != nil && ctx.Err() != nil {
			p.stage += ": observation context ended"
		}
	}()
	phase := "address-verified"
	if r.ResourceID == "transfer-identity" {
		phase = "host-identity-verified"
	}
	if p.phase != phase || len(parents.JSON()) == 0 || !bytes.Equal(parents.JSON(), p.routerParents.JSON()) {
		return nil, time.Time{}, errIdentityInsert
	}
	until, err = p.admit(ctx, scope, r, id, e)
	if err != nil {
		return nil, time.Time{}, err
	}
	p.until = until
	target := sdkIdentityInsertTarget{scope.Account, scope.Project, r.ResourceID, id, bytes.Clone(r.Body)}
	if !target.valid() {
		return nil, time.Time{}, errIdentityInsert
	}
	c := p.owner.store.read
	p.stage = r.ResourceID + " dependency verification"
	before, err := p.identityDependencies(ctx, r.ResourceID)
	if err != nil {
		return nil, time.Time{}, err
	}
	p.stage = r.ResourceID + " creation permission and absence"
	common, _, err := c.readIdentity(ctx, commandContext{account: scope.Account, project: scope.Project})
	if err != nil || common.projectNumber != p.owner.storage.gate.guard.ProjectNumber {
		return nil, time.Time{}, errIdentityInsert
	}
	reader, err := c.prepareBackupAccessReader(ctx, common)
	if err != nil {
		return nil, time.Time{}, err
	}
	probe := backupAccessProbe{Probe: IAMProbe{StepID: r.ResourceID, Principal: scope.Account, Permission: "iam.serviceAccounts.create", FullResourceName: "//cloudresourcemanager.googleapis.com/projects/" + scope.Project, ResourceName: "projects/" + scope.Project, ResourceType: "cloudresourcemanager.googleapis.com/Project", ResourceService: "cloudresourcemanager.googleapis.com"}, Expectation: backupAccessGranted}
	first, err := reader.readDecision(ctx, probe)
	if err != nil {
		return nil, time.Time{}, err
	}
	if err := c.deploymentIdentityAbsent(ctx, common, r.Body); err != nil {
		return nil, time.Time{}, err
	}
	second, err := reader.readDecision(ctx, probe)
	if err != nil {
		return nil, time.Time{}, err
	}
	a, _ := json.Marshal(first)
	b, _ := json.Marshal(second)
	if !bytes.Equal(a, b) {
		return nil, time.Time{}, errIdentityInsert
	}
	after, err := p.identityDependencies(ctx, r.ResourceID)
	if err != nil || !bytes.Equal(before, after) || ctx.Err() != nil || !c.clock().UTC().Before(until) {
		return nil, time.Time{}, errIdentityInsert
	}
	raw, err = json.Marshal(struct {
		Schema                   string
		Scope                    control.DeploymentOwnershipScope
		Target                   sdkIdentityInsertTarget
		Dependencies, Permission json.RawMessage
		ValidUntil               time.Time
	}{"DeploymentIdentityPreparationV1", scope, target, after, b, until})
	if err == nil {
		p.identityTarget, p.identityPreparation, p.phase = target, bytes.Clone(raw), r.ResourceID+"-prepared"
	}
	return raw, until, err
}
func (p *approvedPrivateNetwork) InsertIdentity(ctx context.Context, r provision.ResourceCreationRequest, id string, preparation []byte) (raw []byte, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	defer func() {
		if err != nil && ctx != nil && ctx.Err() != nil {
			p.stage += ": observation context ended"
		}
	}()
	if p.phase != r.ResourceID+"-prepared" || id != p.identityTarget.RequestID || !bytes.Equal(preparation, p.identityPreparation) || !p.matches(r, r.ResourceID, p.owner.store.read.clock().UTC()) || len(p.identityAddress.JSON()) == 0 || !p.current(ctx) {
		return nil, errIdentityInsert
	}
	p.phase, p.stage = r.ResourceID+"-sent", r.ResourceID+" create"
	if c := p.owner.store.read; c.googleIdentity != nil {
		raw, err = c.googleIdentity.insertIdentity(ctx, p.identityTarget)
		if err != nil {
			err = errIdentityInsert
		}
	} else {
		raw, err = c.boundary.insertProvisionedIdentity(ctx, p.owner.store.runtime, p.identityTarget)
	}
	p.identityResponse = bytes.Clone(raw)
	return raw, err
}
func (p *approvedPrivateNetwork) VerifyIdentity(ctx context.Context, r provision.ResourceCreationRequest, id string, preparation, response []byte, sent, received time.Time) (raw []byte, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	defer func() {
		if err != nil && ctx != nil && ctx.Err() != nil {
			p.stage += ": observation context ended"
		}
	}()
	c := p.owner.store.read
	if p.failed || p.phase != r.ResourceID+"-sent" || id != p.identityTarget.RequestID || !bytes.Equal(preparation, p.identityPreparation) || !bytes.Equal(response, p.identityResponse) || !p.matches(r, r.ResourceID, c.clock().UTC()) || received.Before(sent) {
		return nil, errIdentityInsert
	}
	p.stage = r.ResourceID + " original response"
	original, err := parseProvisionedIdentity(response, p.identityTarget)
	if err != nil {
		return nil, err
	}
	partial, _ := json.Marshal(struct {
		Schema   string
		Identity provisionedIdentityWire
	}{"DeploymentIdentityObservedV1", original})
	p.stage = r.ResourceID + " original numeric readback"
	current, err := p.readIdentityIncarnation(ctx, p.identityTarget, original)
	if err != nil {
		return partial, err
	}
	dependencies, err := p.identityDependencies(ctx, r.ResourceID)
	if err != nil {
		return partial, err
	}
	raw, err = json.Marshal(struct {
		Schema                                       string
		Scope                                        control.DeploymentOwnershipScope
		RequestID, PreparationSHA256, ResponseSHA256 string
		Identity, Dependencies                       json.RawMessage
		DispatchedAt, ReceivedAt, ObservedAt         time.Time
	}{"DeploymentIdentityVerifiedV1", p.owner.storage.gate.approval.Scope(), id, backupHash(preparation), backupHash(response), current, dependencies, sent, received, c.clock().UTC()})
	if err == nil {
		if p.identities == nil {
			p.identities = map[string]provisionedIdentityWire{}
			p.identityTargets = map[string]sdkIdentityInsertTarget{}
		}
		p.identities[r.ResourceID] = original
		p.identityTargets[r.ResourceID] = p.identityTarget
		p.phase = r.ResourceID + "-verified"
		p.stage = r.ResourceID + " durable completion"
	}
	return raw, err
}

// identitySettleAttempts and identitySettleDelay bound the read-only
// re-reads of a service account just created: IAM is eventually consistent
// and a new account can briefly read as missing. Only a failed read is
// repeated; a read that returns anything is judged as it is.
var (
	identitySettleAttempts = 6
	identitySettleDelay    = 5 * time.Second
)

func runSettling(ctx context.Context, c *ReadClient, until time.Time, source string, arguments []string) ([]byte, error) {
	return runSettlingRead(ctx, c, until, func(ctx context.Context) ([]byte, error) { return c.run(ctx, source, arguments) })
}

func runSettlingRead(ctx context.Context, c *ReadClient, until time.Time, read func(context.Context) ([]byte, error)) ([]byte, error) {
	var raw []byte
	var err error
	for i := 0; i < identitySettleAttempts; i++ {
		if i > 0 {
			if !c.clock().UTC().Add(identitySettleDelay).Before(until) || waitAcquisitionAccess(ctx, identitySettleDelay) != nil {
				break
			}
		}
		// A received but invalid key document is final, like a caller parser rejection.
		if raw, err = read(ctx); err == nil || errors.Is(err, errGoogleIAMKeysSchema) {
			return raw, err
		}
	}
	return raw, err
}

// Check fresh project-wide account discovery before authorizing identity creation.
func (c *ReadClient) deploymentIdentityAbsent(ctx context.Context, common commandContext, bodyRaw []byte) error {
	raw, err := c.serviceAccounts(withFreshReads(ctx), common)
	var rows []iamServiceAccountListWire
	var body provisionedIdentityBody
	if err != nil || decodeNetworkProviderJSON(raw, &rows) != nil || !backupAuditExactJSON(raw, "email projectId uniqueId") || rows == nil || json.Unmarshal(bodyRaw, &body) != nil {
		return errIdentityInsert
	}
	seenNames, seenIDs := map[string]bool{}, map[string]bool{}
	for _, v := range rows {
		if v.ProjectID != common.project || v.Email == "" || iamContainsControlOrSpace(v.Email) || seenNames[v.Email] || seenIDs[v.UniqueID] || !iamUniqueIDPattern.MatchString(v.UniqueID) || v.Email == body.AccountID+"@"+common.project+".iam.gserviceaccount.com" {
			return errIdentityInsert
		}
		seenNames[v.Email], seenIDs[v.UniqueID] = true, true
	}
	return nil
}

// identityBindingsReviewed accepts no direct bindings, except that once the
// DR copy exists the transfer identity carries exactly its reviewed
// delegation: the project's Storage Transfer agent as token creator, with no
// condition. Any other binding is foreign.
func (p *approvedPrivateNetwork) identityBindingsReviewed(original provisionedIdentityWire, bindings []iamBindingWire) bool {
	if len(bindings) == 0 {
		return true
	}
	transfer, ok := p.identities["transfer-identity"]
	if !ok || p.drDelegation == "" || original.UniqueID != transfer.UniqueID || len(bindings) != 1 {
		return false
	}
	b := bindings[0]
	return b.Role == "roles/iam.serviceAccountTokenCreator" && b.Condition == nil && len(b.Members) == 1 && b.Members[0] == p.drDelegation
}
