// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

//go:embed escrow_insert.py
var escrowInsertProgram string

var escrowSecretIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,255}$`)

var errDeploymentEscrow = errors.New("escrow resource creation incomplete; preserve original records and investigate; do not retry")

// sdkEscrowTarget is one fixed provider mutation. Secret creation has no
// idempotency token and grants use the observed policy etag.
type sdkEscrowTarget struct {
	Account   string          `json:"account"`
	Project   string          `json:"project"`
	Kind      string          `json:"kind"`
	RequestID string          `json:"requestId"`
	Secret    string          `json:"secret,omitempty"`
	Body      json.RawMessage `json:"body"`
}

func (t sdkEscrowTarget) valid() bool {
	if !accountPattern.MatchString(t.Account) || !iamProjectIDPattern.MatchString(t.Project) || !diskInsertRequestID.MatchString(t.RequestID) || len(t.Body) == 0 || len(t.Body) > 16<<10 {
		return false
	}
	switch {
	case t.Kind == "escrow-writer":
		var b provision.HostReadRoleBody
		if t.Secret != "" || decodeProviderJSON(t.Body, &b, false) != nil || !iamRoleIDPattern.MatchString(b.RoleID) || !strings.HasPrefix(b.RoleID, IAMEscrowWriterRoleBase+"_") || b.Role.Stage != IAMRoleStageGA || !slices.Equal(b.Role.IncludedPermissions, iamEscrowWriterPermissions[:]) {
			return false
		}
		raw, _ := json.Marshal(b)
		return bytes.Equal(raw, t.Body)
	case accessBindingKind(t.Kind):
		policy, err := iamParsePolicy(t.Body)
		if err != nil || len(policy.Bindings) != 2 || !strings.HasPrefix(t.Secret, "projects/"+t.Project+"/secrets/") {
			return false
		}
		writer, reader := policy.Bindings[0], policy.Bindings[1]
		if writer.Role > reader.Role {
			writer, reader = reader, writer
		}
		if writer.Condition != nil || reader.Condition != nil || !strings.HasPrefix(writer.Role, "projects/"+t.Project+"/roles/"+IAMEscrowWriterRoleBase+"_") || len(writer.Members) != 1 || !strings.HasSuffix(writer.Members[0], "@"+t.Project+".iam.gserviceaccount.com") || reader.Role != provision.AccessSecretAccessorRole || len(reader.Members) == 0 || len(reader.Members) > 8 {
			return false
		}
		for _, m := range reader.Members {
			if !strings.HasPrefix(m, "serviceAccount:") || !strings.HasSuffix(m, "@"+t.Project+".iam.gserviceaccount.com") || m == writer.Members[0] {
				return false
			}
		}
		raw, err := iamRenderPolicyDocument(policy)
		return err == nil && bytes.Equal(raw, t.Body)
	case slices.Contains(escrowBindingKinds, t.Kind):
		policy, err := iamParsePolicy(t.Body)
		if err != nil || len(policy.Bindings) != 1 || len(policy.Bindings[0].Members) != 1 || policy.Bindings[0].Condition != nil || !strings.HasPrefix(policy.Bindings[0].Role, "projects/"+t.Project+"/roles/"+IAMEscrowWriterRoleBase+"_") || !strings.HasPrefix(policy.Bindings[0].Members[0], "serviceAccount:") || !strings.HasSuffix(policy.Bindings[0].Members[0], "@"+t.Project+".iam.gserviceaccount.com") || !strings.HasPrefix(t.Secret, "projects/"+t.Project+"/secrets/") {
			return false
		}
		raw, err := iamRenderPolicyDocument(policy)
		return err == nil && bytes.Equal(raw, t.Body)
	case slices.Contains(escrowSecretKinds, t.Kind) || accessSecretKind(t.Kind):
		purpose := "escrow"
		if accessSecretKind(t.Kind) {
			purpose = "application"
		}
		var b provision.EscrowSecretBody
		if t.Secret != "" || decodeProviderJSON(t.Body, &b, false) != nil || !escrowSecretIDPattern.MatchString(b.SecretID) || len(b.Secret.Labels) != 3 || b.Secret.Labels["managed-by"] != "ctrldb" || b.Secret.Labels["purpose"] != purpose || len(b.Secret.Replication.UserManaged.Replicas) == 0 {
			return false
		}
		raw, _ := json.Marshal(b)
		return bytes.Equal(raw, t.Body)
	}
	return false
}

var (
	escrowSecretKinds  = []string{"escrow-root", "escrow-pbm", "escrow-keyfile", "escrow-cakey"}
	escrowBindingKinds = []string{"escrow-root-binding", "escrow-pbm-binding", "escrow-keyfile-binding", "escrow-cakey-binding"}
	escrowPhaseOrder   = []string{"escrow-writer", "escrow-root", "escrow-root-binding", "escrow-pbm", "escrow-pbm-binding", "escrow-keyfile", "escrow-keyfile-binding", "escrow-cakey", "escrow-cakey-binding"}
)

// accessSecretKind and accessBindingKind recognise the application access
// steps that continue the escrow chain (access-ca, access-<profile>).
var accessKindPattern = regexp.MustCompile(`^access-[a-z][a-z0-9-]{0,29}[a-z0-9]$`)

func accessSecretKind(kind string) bool {
	return accessKindPattern.MatchString(kind) && !strings.HasSuffix(kind, "-binding")
}
func accessBindingKind(kind string) bool {
	secret, ok := strings.CutSuffix(kind, "-binding")
	return ok && accessKindPattern.MatchString(secret) && !strings.HasSuffix(secret, "-binding")
}
func escrowSecretStep(kind string) bool {
	return slices.Contains(escrowSecretKinds, kind) || accessSecretKind(kind)
}
func escrowBindingStep(kind string) bool {
	return slices.Contains(escrowBindingKinds, kind) || accessBindingKind(kind)
}

type deploymentEscrowStage struct {
	configuration         config.ProvisioningConfiguration
	desired               host.EscrowConfiguration
	access                host.AccessConfiguration
	order                 []string
	definition            IAMRoleDefinition
	target                sdkEscrowTarget
	preparation, response []byte
	roleJSON              []byte
	sinks                 map[string]EscrowSinkIdentity
	sinkJSON              map[string][]byte
	priorPolicy, wanted   iamPolicy
	policies              map[string][]byte
}

// Sinks returns the original creation identities in reviewed key order.
func (s *deploymentEscrowStage) Sinks() []EscrowSinkIdentity {
	var out []EscrowSinkIdentity
	for _, key := range provision.EscrowKeys {
		if sink, ok := s.sinks[key]; ok {
			out = append(out, sink)
		}
	}
	return out
}

// createEscrow follows staged runtime and precedes controller enrollment, so
// every escrow destination exists before the bounded runner session starts.
func (r *approvedDeploymentPrerequisites) createEscrow(ctx context.Context) (response []byte, err error) {
	if r == nil || r.provider == nil || ctx == nil || ctx.Err() != nil || len(r.HostReadBinding.JSON()) == 0 || len(r.HostRuntime) == 0 {
		return nil, errDeploymentEscrow
	}
	p := r.provider
	configuration, desired, definition, err := p.escrowConfiguration()
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	if p.escrow != nil || p.failed || p.phase != "host-runtime-staged" || p.hostRuntime == nil {
		p.mu.Unlock()
		return nil, errDeploymentEscrow
	}
	access, err := host.RenderProvisionedAccess(configuration)
	accessRequests, requestErr := p.plan.AccessRequests(p.owner.store.read.clock().UTC())
	if err != nil || requestErr != nil {
		p.mu.Unlock()
		return nil, errDeploymentEscrow
	}
	order := slices.Clone(escrowPhaseOrder)
	for _, r := range accessRequests {
		order = append(order, r.ResourceID)
	}
	p.escrow = &deploymentEscrowStage{configuration: configuration, desired: desired, access: access, order: order, definition: definition, sinks: map[string]EscrowSinkIdentity{}, sinkJSON: map[string][]byte{}, policies: map[string][]byte{}}
	p.mu.Unlock()
	defer func() {
		if err != nil {
			p.mu.Lock()
			p.failed = true
			stage := p.stage
			p.mu.Unlock()
			_ = p.owner.manager.Stop(context.Background())
			err = fmt.Errorf("%w; %s", err, stage)
		}
	}()
	g := p.owner.storage.gate
	o := control.DeploymentRouterOptions{Owner: p.owner.binding, Approval: g.approval, Provider: p, Directory: g.journal.directory, Clock: g.read.clock}
	r.Escrow, response, err = control.CreateDeploymentEscrow(ctx, o, r.HostReadBinding)
	if err != nil {
		return response, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failed || p.phase != p.escrow.order[len(p.escrow.order)-1]+"-verified" || len(p.escrow.Sinks()) != len(provision.EscrowKeys) || len(p.escrow.sinks) != len(provision.EscrowKeys)+(len(p.escrow.order)-len(escrowPhaseOrder))/2 || len(r.Escrow.JSON()) == 0 {
		return response, errDeploymentEscrow
	}
	p.phase = "escrow-verified"
	return response, nil
}

func (p *approvedPrivateNetwork) escrowConfiguration() (config.ProvisioningConfiguration, host.EscrowConfiguration, IAMRoleDefinition, error) {
	var plan struct {
		Manifest json.RawMessage `json:"manifest"`
	}
	if json.Unmarshal(p.plan.JSON(), &plan) != nil {
		return config.ProvisioningConfiguration{}, host.EscrowConfiguration{}, IAMRoleDefinition{}, errDeploymentEscrow
	}
	doc, err := config.DecodeManifest(plan.Manifest)
	if err != nil {
		return config.ProvisioningConfiguration{}, host.EscrowConfiguration{}, IAMRoleDefinition{}, errDeploymentEscrow
	}
	c, err := config.ProvisioningConfigurationFromManifest(doc)
	if err != nil {
		return config.ProvisioningConfiguration{}, host.EscrowConfiguration{}, IAMRoleDefinition{}, errDeploymentEscrow
	}
	desired, err := host.RenderProvisionedEscrow(c)
	if err != nil {
		return config.ProvisioningConfiguration{}, host.EscrowConfiguration{}, IAMRoleDefinition{}, errDeploymentEscrow
	}
	definition, err := IAMEscrowWriterRole(c.Environment())
	if err != nil || definition.ID != desired.RoleID() {
		return config.ProvisioningConfiguration{}, host.EscrowConfiguration{}, IAMRoleDefinition{}, errDeploymentEscrow
	}
	return c, desired, definition, nil
}

func (p *approvedPrivateNetwork) matchesEscrow(r provision.ResourceCreationRequest) bool {
	requests, err := p.plan.EscrowRequests(p.owner.store.read.clock().UTC())
	if err != nil {
		return false
	}
	access, err := p.plan.AccessRequests(p.owner.store.read.clock().UTC())
	if err != nil {
		return false
	}
	requests = append(requests, access...)
	for _, want := range requests {
		if want.ResourceID == r.ResourceID {
			a, _ := json.Marshal(want)
			b, _ := json.Marshal(r)
			return bytes.Equal(a, b)
		}
	}
	return false
}

func (s *deploymentEscrowStage) expectedPhase(kind string) string {
	i := slices.Index(s.order, kind)
	if i < 0 {
		return ""
	}
	if i == 0 {
		return "host-runtime-staged"
	}
	return s.order[i-1] + "-verified"
}

func escrowKey(kind string) string {
	return strings.TrimSuffix(strings.TrimPrefix(kind, "escrow-"), "-binding")
}

func (s *deploymentEscrowStage) secretName(key string) (string, bool) {
	if key == "access-ca" {
		return s.access.CASecret(), true
	}
	for _, p := range s.access.Profiles() {
		if key == "access-"+p.Name {
			return p.Secret, true
		}
	}
	for _, secret := range s.desired.Secrets() {
		if secret.Key == key {
			return secret.Name, true
		}
	}
	return "", false
}

func (p *approvedPrivateNetwork) PrepareEscrow(ctx context.Context, scope control.DeploymentOwnershipScope, r provision.ResourceCreationRequest, id string, e control.OwnershipEvidence, parents control.DeploymentPrivateNetworkEvidence) (raw []byte, until time.Time, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	s := p.escrow
	if s == nil || p.phase != s.expectedPhase(r.ResourceID) || !p.matchesEscrow(r) || !bytes.Equal(parents.JSON(), p.routerParents.JSON()) {
		return nil, time.Time{}, errDeploymentEscrow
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
	common, _, err := c.readSDKIdentity(ctx, p.owner.store.runtime, commandContext{account: scope.Account, project: scope.Project, zone: p.instanceTarget.Zone})
	if err != nil || common.projectNumber != p.owner.storage.gate.guard.ProjectNumber {
		return nil, time.Time{}, errDeploymentEscrow
	}
	reader, err := c.prepareBackupAccessReader(ctx, common)
	if err != nil {
		return nil, time.Time{}, err
	}
	key := escrowKey(r.ResourceID)
	project := "//cloudresourcemanager.googleapis.com/projects/" + scope.Project
	probe := backupAccessProbe{Probe: IAMProbe{StepID: r.ResourceID, Principal: scope.Account, Permission: "iam.roles.create", FullResourceName: project, ResourceName: "projects/" + scope.Project, ResourceType: "cloudresourcemanager.googleapis.com/Project", ResourceService: "cloudresourcemanager.googleapis.com"}, Expectation: backupAccessGranted}
	target := sdkEscrowTarget{Account: scope.Account, Project: scope.Project, Kind: r.ResourceID, RequestID: id, Body: bytes.Clone(r.Body)}
	switch {
	case escrowSecretStep(r.ResourceID):
		probe.Probe.Permission = "secretmanager.secrets.create"
	case escrowBindingStep(r.ResourceID):
		name, ok := s.secretName(key)
		if !ok {
			return nil, time.Time{}, errDeploymentEscrow
		}
		numbered := "projects/" + common.projectNumber + "/secrets/" + strings.TrimPrefix(name, "projects/"+scope.Project+"/secrets/")
		probe.Probe = IAMProbe{StepID: r.ResourceID, Principal: scope.Account, Permission: "secretmanager.secrets.setIamPolicy", FullResourceName: "//secretmanager.googleapis.com/" + numbered, ResourceName: numbered, ResourceType: "secretmanager.googleapis.com/Secret", ResourceService: "secretmanager.googleapis.com"}
		target.Secret = name
	}
	var decisions []byte
	for pass := 0; pass < 2; pass++ {
		d, readErr := reader.readDecision(ctx, probe)
		if readErr != nil {
			return nil, time.Time{}, readErr
		}
		encoded, _ := json.Marshal(d)
		if pass > 0 && !bytes.Equal(decisions, encoded) {
			return nil, time.Time{}, errDeploymentEscrow
		}
		decisions = encoded
		switch {
		case r.ResourceID == "escrow-writer":
			err = p.prepareEscrowRole(ctx, common, r)
		case escrowSecretStep(r.ResourceID):
			err = p.prepareEscrowSecret(ctx, common, r, key)
		default:
			err = p.prepareEscrowBinding(ctx, common, r, key, pass, &target)
		}
		if err != nil {
			return nil, time.Time{}, err
		}
	}
	after, err := p.hostAccessDependencies(ctx)
	if err != nil || !bytes.Equal(before, after) || !target.valid() || ctx.Err() != nil || !c.clock().UTC().Before(until) {
		return nil, time.Time{}, errDeploymentEscrow
	}
	raw, err = json.Marshal(struct {
		Schema                   string
		Target                   sdkEscrowTarget
		Dependencies, Permission json.RawMessage
		ValidUntil               time.Time
	}{"DeploymentEscrowPreparationV1", target, after, decisions, until})
	if err == nil {
		s.target, s.preparation, s.response = target, bytes.Clone(raw), nil
		p.phase = r.ResourceID + "-prepared"
	}
	return raw, until, err
}

// prepareEscrowRole requires the exact catalog definition and no live or
// deleted role with that ID; an existing role is never adopted here.
func (p *approvedPrivateNetwork) prepareEscrowRole(ctx context.Context, common commandContext, r provision.ResourceCreationRequest) error {
	s := p.escrow
	var body provision.HostReadRoleBody
	if json.Unmarshal(r.Body, &body) != nil || body.RoleID != s.definition.ID || body.Role.Title != s.definition.Title || body.Role.Description != s.definition.Description || body.Role.Stage != s.definition.Stage || !slices.Equal(body.Role.IncludedPermissions, s.definition.Permissions) {
		return errDeploymentEscrow
	}
	raw, err := p.owner.store.read.customRolesWithEtags(ctx, common)
	var rows []struct {
		Name    string `json:"name"`
		Etag    string `json:"etag"`
		Deleted bool   `json:"deleted"`
	}
	if err != nil || decodeNetworkProviderJSON(raw, &rows) != nil || rows == nil {
		return errDeploymentEscrow
	}
	seen := map[string]bool{}
	wanted := IAMCustomRoleName(common.project, body.RoleID)
	for _, row := range rows {
		if !strings.HasPrefix(row.Name, "projects/"+common.project+"/roles/") || !iamRoleNamePattern.MatchString(row.Name) || !iamEtagPattern.MatchString(row.Etag) || seen[row.Name] || row.Name == wanted {
			return errDeploymentEscrow
		}
		seen[row.Name] = true
	}
	return nil
}

// prepareEscrowSecret requires the original role and that no secret with this
// ID exists. Secret IDs are reusable after deletion, so absence is checked
// immediately before the single create dispatch as well as here.
func (p *approvedPrivateNetwork) prepareEscrowSecret(ctx context.Context, common commandContext, r provision.ResourceCreationRequest, key string) error {
	s := p.escrow
	name, ok := s.secretName(key)
	var body provision.EscrowSecretBody
	if !ok || json.Unmarshal(r.Body, &body) != nil || "projects/"+common.project+"/secrets/"+body.SecretID != name {
		return errDeploymentEscrow
	}
	if _, err := p.readOriginalEscrowRole(ctx, common); err != nil {
		return err
	}
	return p.escrowSecretAbsent(ctx, common, body.SecretID)
}

func (p *approvedPrivateNetwork) escrowSecretAbsent(ctx context.Context, common commandContext, id string) error {
	reader := p.owner.store.read
	var raw []byte
	var err error
	if reader.googleIdentity != nil {
		raw, err = reader.googleSecrets(ctx, common)
	} else {
		raw, err = reader.run(ctx, "escrow secret absence", globalArguments(common, "secrets", "list", "--format=json(name)"))
	}
	var rows []struct {
		Name string `json:"name"`
	}
	if err != nil || decodeNetworkProviderJSON(raw, &rows) != nil || rows == nil {
		return errDeploymentEscrow
	}
	for _, row := range rows {
		pieces := strings.Split(row.Name, "/")
		if len(pieces) != 4 || pieces[0] != "projects" || pieces[1] != common.projectNumber || pieces[2] != "secrets" || pieces[3] == id {
			return errDeploymentEscrow
		}
	}
	return nil
}

func (p *approvedPrivateNetwork) readOriginalEscrowRoleUncached(ctx context.Context, common commandContext) ([]byte, error) {
	s := p.escrow
	reader := p.owner.store.read
	var raw []byte
	var err error
	if reader.googleIdentity != nil {
		raw, err = reader.googleCustomRole(ctx, common, s.definition.ID)
	} else {
		raw, err = reader.run(ctx, "original escrow writer role", iamRoleDescribeArguments(common, s.definition.ID).arguments)
	}
	if err != nil {
		return nil, err
	}
	observed, err := iamParseRole(raw, common.project, s.definition.ID)
	if err != nil || !iamRoleMatches(observed, s.definition) {
		return nil, errDeploymentEscrow
	}
	canonical, _ := json.Marshal(observed)
	if len(s.roleJSON) == 0 || !bytes.Equal(canonical, s.roleJSON) {
		return nil, errDeploymentEscrow
	}
	return canonical, nil
}

// readOriginalEscrowSecret compares current metadata with the creation response.
func (p *approvedPrivateNetwork) readOriginalEscrowSecretUncached(ctx context.Context, common commandContext, key string) ([]byte, error) {
	s := p.escrow
	sink, ok := s.sinks[key]
	if !ok {
		return nil, errDeploymentEscrow
	}
	id := strings.TrimPrefix(sink.Name, "projects/"+common.project+"/secrets/")
	raw, err := p.owner.store.read.run(ctx, "original escrow secret", globalArguments(common, "secrets", "describe", id, "--format=json"))
	if err != nil {
		return nil, err
	}
	observed, err := parseHostSecretSink(raw, sink, common.projectNumber, s.configuration.Environment(), sinkPurpose(key), s.desired.ReplicationRegions())
	if err != nil {
		return nil, errDeploymentEscrow
	}
	canonical, _ := json.Marshal(observed)
	if !bytes.Equal(canonical, s.sinkJSON[key]) {
		return nil, errDeploymentEscrow
	}
	return canonical, nil
}

// prepareEscrowBinding grants only to an original secret with no existing
// direct policy. The rendered policy carries that observed etag.
func (p *approvedPrivateNetwork) prepareEscrowBinding(ctx context.Context, common commandContext, r provision.ResourceCreationRequest, key string, pass int, target *sdkEscrowTarget) error {
	s := p.escrow
	role := IAMCustomRoleName(common.project, s.definition.ID)
	writer := "serviceAccount:" + s.desired.WriterServiceAccount()
	bindings := []iamPolicyBinding{{Role: role, Members: []string{writer}}}
	if accessBindingKind(r.ResourceID) {
		var body provision.AccessSecretBindingBody
		readers := s.accessReaders(key)
		if decodeProviderJSON(r.Body, &body, false) != nil || body.Secret != target.Secret || len(body.Bindings) != 2 || body.Bindings[0].Role != role || !slices.Equal(body.Bindings[0].Members, []string{writer}) || body.Bindings[1].Role != provision.AccessSecretAccessorRole || len(readers) == 0 || !slices.Equal(body.Bindings[1].Members, readers) {
			return errDeploymentEscrow
		}
		bindings = append(bindings, iamPolicyBinding{Role: provision.AccessSecretAccessorRole, Members: slices.Clone(readers)})
	} else {
		var body provision.EscrowSecretBindingBody
		if decodeProviderJSON(r.Body, &body, false) != nil || body.Secret != target.Secret || body.Role != role || !slices.Equal(body.Members, []string{writer}) {
			return errDeploymentEscrow
		}
	}
	if _, err := p.readOriginalEscrowRole(ctx, common); err != nil {
		return err
	}
	if _, err := p.readOriginalEscrowSecret(ctx, common, key); err != nil {
		return err
	}
	raw, err := p.owner.store.read.run(ctx, "escrow secret prior policy", globalArguments(common, "secrets", "get-iam-policy", strings.TrimPrefix(target.Secret, "projects/"+common.project+"/secrets/"), "--format=json"))
	if err != nil {
		return err
	}
	before, err := parseEmptySecretPolicy(raw)
	if err != nil {
		return err
	}
	if pass > 0 && (before.Etag != s.priorPolicy.Etag || before.Version != s.priorPolicy.Version) {
		return errDeploymentEscrow
	}
	wanted := iamPolicy{Bindings: bindings, Etag: before.Etag, Version: iamPolicyVersion}
	s.priorPolicy, s.wanted = before, wanted
	target.Body, err = iamRenderPolicyDocument(wanted)
	return err
}

func (p *approvedPrivateNetwork) InsertEscrow(ctx context.Context, r provision.ResourceCreationRequest, id string, preparation []byte) (raw []byte, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	s := p.escrow
	if s == nil || p.failed || p.phase != r.ResourceID+"-prepared" || id != s.target.RequestID || !bytes.Equal(preparation, s.preparation) || !p.matchesEscrow(r) || !p.current(ctx) {
		return nil, errDeploymentEscrow
	}
	common := commandContext{account: s.target.Account, project: s.target.Project, zone: p.instanceTarget.Zone, projectNumber: p.owner.storage.gate.guard.ProjectNumber}
	// Immediately recheck the facts the single dispatch depends on.
	switch {
	case escrowSecretStep(r.ResourceID):
		var body provision.EscrowSecretBody
		if json.Unmarshal(r.Body, &body) != nil {
			return nil, errDeploymentEscrow
		}
		if _, err = p.readOriginalEscrowRole(ctx, common); err == nil {
			err = p.escrowSecretAbsent(ctx, common, body.SecretID)
		}
	case escrowBindingStep(r.ResourceID):
		if _, err = p.readOriginalEscrowRole(ctx, common); err == nil {
			_, err = p.readOriginalEscrowSecret(ctx, common, escrowKey(r.ResourceID))
		}
	}
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil || !p.owner.store.read.clock().UTC().Before(p.until) {
		return nil, errDeploymentEscrow
	}
	p.phase, p.stage = r.ResourceID+"-sent", r.ResourceID+" single dispatch"
	if c := p.owner.store.read; c.googleIdentity != nil {
		raw, err = c.googleIdentity.insertEscrow(ctx, s.target)
		if err != nil {
			err = errDeploymentEscrow
		}
	} else {
		raw, err = c.boundary.insertEscrow(ctx, p.owner.store.runtime, s.target)
	}
	s.response = bytes.Clone(raw)
	return raw, err
}

func (p *approvedPrivateNetwork) VerifyEscrow(ctx context.Context, r provision.ResourceCreationRequest, id string, preparation, response []byte, sent, received time.Time) (raw []byte, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	s := p.escrow
	c := p.owner.store.read
	if s == nil || p.failed || p.phase != r.ResourceID+"-sent" || id != s.target.RequestID || !bytes.Equal(preparation, s.preparation) || !bytes.Equal(response, s.response) || !p.matchesEscrow(r) || received.Before(sent) {
		return nil, errDeploymentEscrow
	}
	common, _, err := c.readSDKIdentity(ctx, p.owner.store.runtime, commandContext{account: s.target.Account, project: s.target.Project, zone: p.instanceTarget.Zone})
	if err != nil || common.projectNumber != p.owner.storage.gate.guard.ProjectNumber {
		return nil, errDeploymentEscrow
	}
	p.stage = r.ResourceID + " original response and independent readback"
	var observed []byte
	key := escrowKey(r.ResourceID)
	switch {
	case r.ResourceID == "escrow-writer":
		observed, err = p.verifyEscrowRole(ctx, common, response)
	case escrowSecretStep(r.ResourceID):
		observed, err = p.verifyEscrowSecret(ctx, common, key, response, sent, received)
	default:
		observed, err = p.verifyEscrowBinding(ctx, common, key, response)
	}
	if err != nil {
		return bytes.Clone(observed), err
	}
	dependencies, err := p.hostAccessDependencies(ctx)
	if err != nil || ctx.Err() != nil || !c.clock().UTC().Before(p.until) {
		return bytes.Clone(observed), errDeploymentEscrow
	}
	raw, err = json.Marshal(struct {
		Schema, RequestID    string
		Result, Dependencies json.RawMessage
		ObservedAt           time.Time
	}{"DeploymentEscrowVerifiedV1", id, observed, dependencies, c.clock().UTC()})
	if err == nil {
		p.phase, p.stage = r.ResourceID+"-verified", r.ResourceID+" durable completion"
	}
	return raw, err
}

func (p *approvedPrivateNetwork) verifyEscrowRole(ctx context.Context, common commandContext, response []byte) ([]byte, error) {
	s := p.escrow
	original, err := iamParseRole(response, common.project, s.definition.ID)
	if err != nil || !iamRoleMatches(original, s.definition) {
		return nil, errDeploymentEscrow
	}
	s.roleJSON, _ = json.Marshal(original)
	for pass := 0; pass < 2; pass++ {
		if _, err := p.readOriginalEscrowRole(ctx, common); err != nil {
			return bytes.Clone(s.roleJSON), err
		}
	}
	return bytes.Clone(s.roleJSON), nil
}

// verifyEscrowSecret takes the sink identity only from the original create
// response; a matching name later is never accepted as creation evidence.
func (p *approvedPrivateNetwork) verifyEscrowSecret(ctx context.Context, common commandContext, key string, response []byte, sent, received time.Time) ([]byte, error) {
	s := p.escrow
	name, ok := s.secretName(key)
	var created struct {
		CreateTime time.Time `json:"createTime"`
	}
	if !ok || json.Unmarshal(response, &created) != nil || created.CreateTime.Location() != time.UTC {
		return nil, errDeploymentEscrow
	}
	// The provider stamps creation between dispatch and response; allow only
	// bounded workstation clock skew around that window.
	if created.CreateTime.Before(sent.Add(-5*time.Minute)) || created.CreateTime.After(received.Add(5*time.Minute)) {
		return nil, errDeploymentEscrow
	}
	sink := EscrowSinkIdentity{Key: key, Name: name, CreatedAt: created.CreateTime}
	original, err := parseHostSecretSink(response, sink, common.projectNumber, s.configuration.Environment(), sinkPurpose(key), s.desired.ReplicationRegions())
	if err != nil {
		return nil, errDeploymentEscrow
	}
	s.sinks[key] = sink
	s.sinkJSON[key], _ = json.Marshal(original)
	for pass := 0; pass < 2; pass++ {
		if _, err := p.readOriginalEscrowSecret(ctx, common, key); err != nil {
			return bytes.Clone(s.sinkJSON[key]), err
		}
	}
	if _, err := p.readOriginalEscrowRole(ctx, common); err != nil {
		return bytes.Clone(s.sinkJSON[key]), err
	}
	return json.Marshal(struct {
		Sink     EscrowSinkIdentity
		Metadata json.RawMessage
	}{sink, s.sinkJSON[key]})
}

func (p *approvedPrivateNetwork) verifyEscrowBinding(ctx context.Context, common commandContext, key string, response []byte) ([]byte, error) {
	s := p.escrow
	role := IAMCustomRoleName(common.project, s.definition.ID)
	result, err := iamParsePolicy(response)
	if err != nil || result.Etag == s.priorPolicy.Etag || !iamEqualPolicyBindings(result, s.wanted) {
		return nil, errDeploymentEscrow
	}
	if !strings.HasPrefix(key, "access-") {
		if _, err := parseEscrowPolicy(response, role, s.desired.WriterServiceAccount()); err != nil {
			return nil, errDeploymentEscrow
		}
	}
	canonical, err := iamRenderPolicyDocument(result)
	if err != nil {
		return nil, err
	}
	sink := s.sinks[key]
	id := strings.TrimPrefix(sink.Name, "projects/"+common.project+"/secrets/")
	for pass := 0; pass < 2; pass++ {
		if _, err := p.readOriginalEscrowRole(ctx, common); err != nil {
			return canonical, err
		}
		if _, err := p.readOriginalEscrowSecret(ctx, common, key); err != nil {
			return canonical, err
		}
		raw, err := p.owner.store.read.run(ctx, "escrow grant readback", globalArguments(common, "secrets", "get-iam-policy", id, "--format=json"))
		if err != nil {
			return canonical, err
		}
		readback, err := iamParsePolicy(raw)
		if err != nil || readback.Etag != result.Etag || !iamEqualPolicyBindings(readback, result) {
			return canonical, errDeploymentEscrow
		}
	}
	s.policies[key] = canonical
	return json.Marshal(struct{ Policy json.RawMessage }{canonical})
}

// parseEmptySecretPolicy accepts only a policy with no bindings. The provider
// omits version and bindings for a new secret, so only etag (and an optional
// version 1) may be present; any other field or binding refuses the grant.
func parseEmptySecretPolicy(raw []byte) (iamPolicy, error) {
	var wire struct {
		Etag    string `json:"etag"`
		Version int64  `json:"version"`
	}
	if decodeNetworkProviderJSON(raw, &wire) != nil || !iamEtagPattern.MatchString(wire.Etag) || (wire.Version != 0 && wire.Version != 1) {
		return iamPolicy{}, errDeploymentEscrow
	}
	return iamPolicy{Etag: wire.Etag, Version: 1}, nil
}

// sinkPurpose is the label each host-written secret carries.
func sinkPurpose(key string) string {
	if strings.HasPrefix(key, "access-") {
		return "application"
	}
	return "escrow"
}

// accessReaders returns the reviewed consumer identities for an access key.
func (s *deploymentEscrowStage) accessReaders(key string) []string {
	if key == "access-ca" {
		return s.access.CAReaders()
	}
	for _, p := range s.access.Profiles() {
		if key == "access-"+p.Name {
			return p.Readers
		}
	}
	return nil
}

// AccessSinks returns the original access secret identities in plan order.
func (s *deploymentEscrowStage) AccessSinks() []EscrowSinkIdentity {
	var out []EscrowSinkIdentity
	for _, kind := range s.order {
		if sink, ok := s.sinks[kind]; ok && strings.HasPrefix(kind, "access-") {
			out = append(out, sink)
		}
	}
	return out
}
