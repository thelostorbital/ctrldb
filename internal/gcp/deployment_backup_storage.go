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
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

//go:embed backup_storage_insert.py
var backupStorageInsertProgram string

var errDeploymentBackupStorage = errors.New("protected backup storage creation incomplete; preserve original records and investigate; do not retry")

// sdkBackupStorageTarget is one fixed mutation. Provider-assigned identities in
// Body/Parent come only from this operation's verified original creations.
type sdkBackupStorageTarget struct {
	Account   string          `json:"account"`
	Project   string          `json:"project"`
	Kind      string          `json:"kind"`
	RequestID string          `json:"requestId"`
	Location  string          `json:"location,omitempty"`
	Bucket    string          `json:"bucket,omitempty"`
	Parent    string          `json:"parent,omitempty"`
	PolicyID  string          `json:"policyId,omitempty"`
	Body      json.RawMessage `json:"body"`
}

func (t sdkBackupStorageTarget) valid() bool {
	if !accountPattern.MatchString(t.Account) || !iamProjectIDPattern.MatchString(t.Project) || !diskInsertRequestID.MatchString(t.RequestID) || !slices.Contains(provision.BackupStorageKinds, t.Kind) || len(t.Body) == 0 || len(t.Body) > 16<<10 || !json.Valid(t.Body) {
		return false
	}
	switch t.Kind {
	case "backup-tag-binding", "dr-backup-tag-binding":
		return t.Location != "" && t.Bucket == "" && t.Parent == "" && t.PolicyID == ""
	case "backup-iam", "dr-backup-iam":
		return storageBucketNamePattern.MatchString(t.Bucket) && t.Location == "" && t.Parent == "" && t.PolicyID == ""
	case "backup-deny", "dr-backup-deny":
		return backupPolicyID.MatchString(t.PolicyID) && strings.HasPrefix(t.Parent, "policies/cloudresourcemanager.googleapis.com%2Fprojects%2F") && strings.HasSuffix(t.Parent, "/denypolicies") && t.Location == "" && t.Bucket == ""
	}
	return t.Location == "" && t.Bucket == "" && t.Parent == "" && t.PolicyID == ""
}

type deploymentBackupStage struct {
	configuration         config.ProvisioningConfiguration
	target                sdkBackupStorageTarget
	preparation, response []byte
	number                string
	tagKey                string
	tagValues             map[string]string
	buckets               map[string]control.BucketDescriptor
	iam                   map[string]string
	deny                  map[string]string
	observed              map[string][]byte
}

var backupClassOf = map[string]string{"backup-tag-home": BackupHome, "backup-tag-dr": BackupDR, "backup": BackupHome, "dr-backup": BackupDR, "backup-iam": BackupHome, "dr-backup-iam": BackupDR, "backup-tag-binding": BackupHome, "dr-backup-tag-binding": BackupDR, "backup-deny": BackupHome, "dr-backup-deny": BackupDR}

// createBackupStorage follows verified escrow and precedes enrollment, so every
// PBM destination exists before the bounded runner session starts.
func (r *approvedDeploymentPrerequisites) createBackupStorage(ctx context.Context) (response []byte, err error) {
	if r == nil || r.provider == nil || ctx == nil || ctx.Err() != nil || len(r.Escrow.JSON()) == 0 {
		return nil, errDeploymentBackupStorage
	}
	p := r.provider
	p.mu.Lock()
	if p.backup != nil || p.failed || p.phase != "escrow-verified" || p.escrow == nil {
		p.mu.Unlock()
		return nil, errDeploymentBackupStorage
	}
	p.backup = &deploymentBackupStage{configuration: p.escrow.configuration, number: p.owner.storage.gate.guard.ProjectNumber, tagValues: map[string]string{}, buckets: map[string]control.BucketDescriptor{}, iam: map[string]string{}, deny: map[string]string{}, observed: map[string][]byte{}}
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
	r.BackupStorage, response, err = control.CreateDeploymentBackupStorage(ctx, o, r.Escrow)
	if err != nil {
		return response, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failed || p.phase != "dr-backup-deny-verified" || len(p.backup.deny) != 2 || len(r.BackupStorage.JSON()) == 0 {
		return response, errDeploymentBackupStorage
	}
	p.phase = "backup-storage-verified"
	return response, nil
}

func (p *approvedPrivateNetwork) matchesBackupStorage(r provision.ResourceCreationRequest) bool {
	requests, err := p.plan.BackupStorageRequests(p.owner.store.read.clock().UTC())
	if err != nil {
		return false
	}
	for _, want := range requests {
		if want.ResourceID == r.ResourceID {
			a, _ := json.Marshal(want)
			b, _ := json.Marshal(r)
			return bytes.Equal(a, b)
		}
	}
	return false
}

func backupExpectedPhase(kind string) string {
	i := slices.Index(provision.BackupStorageKinds, kind)
	switch {
	case i < 0:
		return ""
	case i == 0:
		return "escrow-verified"
	}
	return provision.BackupStorageKinds[i-1] + "-verified"
}

// denyRequest binds one class to original tag and writer creations.
func (p *approvedPrivateNetwork) denyRequest(class, policyID string) (BackupDenyRequest, error) {
	s := p.backup
	writer := "host-identity"
	if class == BackupDR {
		writer = "transfer-identity"
	}
	identity, ok := p.identities[writer]
	if !ok || s.tagKey == "" || s.tagValues[class] == "" {
		return BackupDenyRequest{}, errDeploymentBackupStorage
	}
	if policyID == "" {
		policyID = "ctrldb-" + s.configuration.Environment() + "-backup-home"
		if class == BackupDR {
			policyID = "ctrldb-" + s.configuration.Environment() + "-backup-dr"
		}
	}
	return BackupDenyRequest{Configuration: s.configuration, Class: class, ProjectNumber: s.number, PolicyID: policyID, TagKeyID: s.tagKey, TagValueID: s.tagValues[class], Writer: identity.IAMServiceAccountObservation}, nil
}

func (p *approvedPrivateNetwork) PrepareBackupStorage(ctx context.Context, scope control.DeploymentOwnershipScope, r provision.ResourceCreationRequest, id string, e control.OwnershipEvidence, parents control.DeploymentPrivateNetworkEvidence) (raw []byte, until time.Time, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	s := p.backup
	p.stage = r.ResourceID + " reviewed request, phase and parents"
	if s == nil || p.phase != backupExpectedPhase(r.ResourceID) || !p.matchesBackupStorage(r) || !bytes.Equal(parents.JSON(), p.routerParents.JSON()) {
		return nil, time.Time{}, errDeploymentBackupStorage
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
	p.stage = r.ResourceID + " SDK identity"
	c := p.owner.store.read
	common, _, err := c.readSDKIdentity(ctx, p.owner.store.runtime, commandContext{account: scope.Account, project: scope.Project, zone: p.instanceTarget.Zone})
	if err != nil || common.projectNumber != s.number {
		return nil, time.Time{}, errDeploymentBackupStorage
	}
	reader, err := c.prepareBackupAccessReader(ctx, common)
	if err != nil {
		return nil, time.Time{}, err
	}
	target := sdkBackupStorageTarget{Account: scope.Account, Project: scope.Project, Kind: r.ResourceID, RequestID: id}
	class := backupClassOf[r.ResourceID]
	p.stage = r.ResourceID + " permission probe"
	probe, ok := backupStorageProbe(r.ResourceID, scope.Account, scope.Project, s.tagKey, s.buckets[class].Identity.Name)
	if !ok {
		return nil, time.Time{}, errDeploymentBackupStorage
	}
	var decisions []byte
	for pass := 0; pass < 2; pass++ {
		d, readErr := reader.readDecision(ctx, backupAccessProbe{Probe: probe, Expectation: backupAccessGranted})
		if readErr != nil {
			return nil, time.Time{}, readErr
		}
		encoded, _ := json.Marshal(d)
		if pass > 0 && !bytes.Equal(decisions, encoded) {
			return nil, time.Time{}, errDeploymentBackupStorage
		}
		decisions = encoded
		p.stage = r.ResourceID + " absence and dispatch body"
		if err := p.prepareBackupTarget(ctx, common, r, class, pass, &target); err != nil {
			return nil, time.Time{}, err
		}
		p.stage = r.ResourceID + " permission probe"
	}
	p.stage = r.ResourceID + " dependencies after preparation"
	after, err := p.hostAccessDependencies(ctx)
	if err != nil || !bytes.Equal(before, after) || !target.valid() || ctx.Err() != nil || !c.clock().UTC().Before(until) {
		return nil, time.Time{}, errDeploymentBackupStorage
	}
	raw, err = json.Marshal(struct {
		Schema                   string
		Target                   sdkBackupStorageTarget
		Dependencies, Permission json.RawMessage
		ValidUntil               time.Time
	}{"DeploymentBackupStoragePreparationV1", target, after, decisions, until})
	if err == nil {
		s.target, s.preparation, s.response = target, bytes.Clone(raw), nil
		p.phase = r.ResourceID + "-prepared"
	}
	return raw, until, err
}

// backupStorageProbe is the single create-time permission each step needs,
// evaluated on the resource that holds the governing policy.
func backupStorageProbe(kind, account, project, tagKey, bucket string) (IAMProbe, bool) {
	probe := IAMProbe{StepID: kind, Principal: account, FullResourceName: "//cloudresourcemanager.googleapis.com/projects/" + project, ResourceName: "projects/" + project, ResourceType: "cloudresourcemanager.googleapis.com/Project", ResourceService: "cloudresourcemanager.googleapis.com"}
	switch kind {
	case "backup-tag-key":
		probe.Permission = "resourcemanager.tagKeys.create"
	case "backup-tag-home", "backup-tag-dr":
		if tagKey == "" {
			return IAMProbe{}, false
		}
		probe = IAMProbe{StepID: kind, Principal: account, Permission: "resourcemanager.tagValues.create", FullResourceName: "//cloudresourcemanager.googleapis.com/" + tagKey, ResourceName: tagKey, ResourceType: "cloudresourcemanager.googleapis.com/TagKey", ResourceService: "cloudresourcemanager.googleapis.com"}
	case "backup", "dr-backup":
		probe.Permission = "storage.buckets.create"
	case "backup-deny", "dr-backup-deny":
		probe.Permission = "iam.denypolicies.create"
	case "backup-iam", "dr-backup-iam", "backup-tag-binding", "dr-backup-tag-binding":
		if bucket == "" {
			return IAMProbe{}, false
		}
		permission := "storage.buckets.setIamPolicy"
		if strings.HasSuffix(kind, "tag-binding") {
			permission = "storage.buckets.createTagBinding"
		}
		probe = IAMProbe{StepID: kind, Principal: account, Permission: permission, FullResourceName: "//storage.googleapis.com/projects/_/buckets/" + bucket, ResourceName: "projects/_/buckets/" + bucket, ResourceType: "storage.googleapis.com/Bucket", ResourceService: "storage.googleapis.com"}
	default:
		return IAMProbe{}, false
	}
	return probe, true
}

// prepareBackupTarget proves absence (or the exact original predecessor) and
// renders the single dispatch body. Existing resources are never adopted.
func (p *approvedPrivateNetwork) prepareBackupTarget(ctx context.Context, common commandContext, r provision.ResourceCreationRequest, class string, pass int, target *sdkBackupStorageTarget) error {
	s := p.backup
	c := p.owner.store.read
	switch r.ResourceID {
	case "backup-tag-key", "backup-tag-home", "backup-tag-dr":
		var body provision.BackupTagBody
		if decodeProviderJSON(r.Body, &body, false) != nil {
			return errDeploymentBackupStorage
		}
		group, parent := "keys", "projects/"+s.number
		if r.ResourceID != "backup-tag-key" {
			if s.tagKey == "" || body.ShortName != class {
				return errDeploymentBackupStorage
			}
			group, parent = "values", s.tagKey
		}
		if err := p.backupTagAbsent(ctx, common, group, parent, body.ShortName); err != nil {
			return err
		}
		target.Body, _ = json.Marshal(struct {
			Parent      string `json:"parent"`
			ShortName   string `json:"shortName"`
			Description string `json:"description"`
		}{parent, body.ShortName, body.Description})
	case "backup", "dr-backup":
		var body provision.BackupBucketBody
		if decodeProviderJSON(r.Body, &body, false) != nil {
			return errDeploymentBackupStorage
		}
		if _, err := c.observeBucketNameAbsence(ctx, bucketNameInventoryTarget{Account: common.account, Project: common.project, ProjectNumber: s.number, Name: body.Name}); err != nil {
			return err
		}
		target.Body = bytes.Clone(r.Body)
	case "backup-iam", "dr-backup-iam":
		var body provision.BackupBucketIAMBody
		original := s.buckets[class]
		if decodeProviderJSON(r.Body, &body, false) != nil || body.Bucket != original.Identity.Name {
			return errDeploymentBackupStorage
		}
		if _, err := p.readOriginalBackupBucket(ctx, common, class); err != nil {
			return err
		}
		raw, err := c.run(ctx, "backup bucket prior policy", globalArguments(common, "storage", "buckets", "get-iam-policy", "gs://"+body.Bucket, "--format=json"))
		if err != nil {
			return err
		}
		var prior struct {
			Etag string `json:"etag"`
		}
		if json.Unmarshal(raw, &prior) != nil || !iamEtagPattern.MatchString(prior.Etag) || (pass > 0 && prior.Etag != s.iam[class+"-prior"]) {
			return errDeploymentBackupStorage
		}
		s.iam[class+"-prior"] = prior.Etag
		target.Bucket = body.Bucket
		target.Body, _ = json.Marshal(struct {
			Bindings []provision.BackupIAMBinding `json:"bindings"`
			Etag     string                       `json:"etag"`
			Version  int                          `json:"version"`
		}{body.Bindings, prior.Etag, 1})
	case "backup-tag-binding", "dr-backup-tag-binding":
		var body provision.BackupTagBindingBody
		original := s.buckets[class]
		if decodeProviderJSON(r.Body, &body, false) != nil || body.Class != class || body.Parent != "//storage.googleapis.com/projects/_/buckets/"+original.Identity.Name || body.Location != original.Identity.Location || s.tagValues[class] == "" || s.iam[class] == "" {
			return errDeploymentBackupStorage
		}
		if _, err := p.readOriginalBackupBucket(ctx, common, class); err != nil {
			return err
		}
		raw, err := c.run(ctx, "backup tag binding absence", globalArguments(common, "resource-manager", "tags", "bindings", "list", "--parent="+body.Parent, "--location="+body.Location, "--format=json"))
		var rows []json.RawMessage
		if err != nil || decodeNetworkProviderJSON(raw, &rows) != nil || rows == nil || len(rows) != 0 {
			return errDeploymentBackupStorage
		}
		target.Location = body.Location
		target.Body, _ = json.Marshal(struct {
			Parent   string `json:"parent"`
			TagValue string `json:"tagValue"`
		}{body.Parent, s.tagValues[class]})
	case "backup-deny", "dr-backup-deny":
		var body provision.BackupDenyBody
		if decodeProviderJSON(r.Body, &body, false) != nil || body.Class != class || body.Bucket != s.buckets[class].Identity.Name {
			return errDeploymentBackupStorage
		}
		request, err := p.denyRequest(class, body.PolicyID)
		if err != nil {
			return err
		}
		policy, err := RenderBackupDenyPolicy(request)
		if err != nil {
			return err
		}
		if _, err := c.observeBackupTags(ctx, common, request); err != nil {
			return err
		}
		if common.projectNumber != s.number || c.verifyBackupDenyPolicyAbsent(ctx, common, body.PolicyID) != nil {
			return errDeploymentBackupStorage
		}
		target.PolicyID, target.Parent, target.Body = body.PolicyID, "policies/cloudresourcemanager.googleapis.com%2Fprojects%2F"+s.number+"/denypolicies", policy.JSON()
	default:
		return errDeploymentBackupStorage
	}
	return nil
}

func (p *approvedPrivateNetwork) backupTagAbsent(ctx context.Context, common commandContext, group, parent, short string) error {
	var raw []byte
	var err error
	if group == "keys" {
		raw, err = p.owner.store.read.readBackupTagKeys(ctx, common, parent, false)
	} else {
		raw, err = p.owner.store.read.run(ctx, "backup tag absence", globalArguments(common, "resource-manager", "tags", group, "list", "--parent="+parent, "--format=json(name,shortName)"))
	}
	var rows []struct {
		Name      string `json:"name"`
		ShortName string `json:"shortName"`
	}
	if err != nil || decodeNetworkProviderJSON(raw, &rows) != nil || rows == nil {
		return errDeploymentBackupStorage
	}
	for _, row := range rows {
		if row.ShortName == short {
			return errDeploymentBackupStorage
		}
	}
	return nil
}

// readOriginalBackupBucket compares current settings with the creation response.
func (p *approvedPrivateNetwork) readOriginalBackupBucketUncached(ctx context.Context, common commandContext, class string) ([]byte, error) {
	s := p.backup
	original, ok := s.buckets[class]
	request, err := p.denyRequest(class, "")
	if !ok || err != nil {
		return nil, errDeploymentBackupStorage
	}
	raw, err := p.owner.store.read.run(ctx, "original backup bucket", globalArguments(common, "storage", "buckets", "describe", "gs://"+original.Identity.Name, "--raw", "--format="+backupBucketProjection))
	if err != nil {
		return nil, err
	}
	observed, err := compareBackupBucket(raw, request, original, p.owner.store.read.clock().UTC())
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct{ Settings string }{observed.SettingsSHA256})
}

func (p *approvedPrivateNetwork) InsertBackupStorage(ctx context.Context, r provision.ResourceCreationRequest, id string, preparation []byte) (raw []byte, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	s := p.backup
	if s == nil || p.failed || p.phase != r.ResourceID+"-prepared" || id != s.target.RequestID || !bytes.Equal(preparation, s.preparation) || !p.matchesBackupStorage(r) || !p.current(ctx) {
		return nil, errDeploymentBackupStorage
	}
	if ctx.Err() != nil || !p.owner.store.read.clock().UTC().Before(p.until) {
		return nil, errDeploymentBackupStorage
	}
	p.phase, p.stage = r.ResourceID+"-sent", r.ResourceID+" single dispatch"
	raw, err = p.owner.store.read.boundary.insertBackupStorage(ctx, p.owner.store.runtime, s.target)
	s.response = bytes.Clone(raw)
	return raw, err
}

func (p *approvedPrivateNetwork) VerifyBackupStorage(ctx context.Context, r provision.ResourceCreationRequest, id string, preparation, response []byte, sent, received time.Time) (raw []byte, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.poison(&err)
	s := p.backup
	c := p.owner.store.read
	if s == nil || p.failed || p.phase != r.ResourceID+"-sent" || id != s.target.RequestID || !bytes.Equal(preparation, s.preparation) || !bytes.Equal(response, s.response) || !p.matchesBackupStorage(r) || received.Before(sent) {
		return nil, errDeploymentBackupStorage
	}
	common, _, err := c.readSDKIdentity(ctx, p.owner.store.runtime, commandContext{account: s.target.Account, project: s.target.Project, zone: p.instanceTarget.Zone})
	if err != nil || common.projectNumber != s.number {
		return nil, errDeploymentBackupStorage
	}
	p.stage = r.ResourceID + " original response and independent readback"
	observed, err := p.verifyBackupTarget(ctx, common, r, backupClassOf[r.ResourceID], response, sent, received)
	if err != nil {
		return bytes.Clone(observed), err
	}
	dependencies, err := p.hostAccessDependencies(ctx)
	if err != nil || ctx.Err() != nil || !c.clock().UTC().Before(p.until) {
		return bytes.Clone(observed), errDeploymentBackupStorage
	}
	s.observed[r.ResourceID] = bytes.Clone(observed)
	raw, err = json.Marshal(struct {
		Schema, RequestID    string
		Result, Dependencies json.RawMessage
		ObservedAt           time.Time
	}{"DeploymentBackupStorageVerifiedV1", id, observed, dependencies, c.clock().UTC()})
	if err == nil {
		p.phase, p.stage = r.ResourceID+"-verified", r.ResourceID+" durable completion"
	}
	return raw, err
}

// pollBackup repeats a read until it succeeds or the bounded stage ends. Only
// readiness is awaited; a mismatching resource still fails at final comparison.
func pollBackup(ctx context.Context, read func() ([]byte, error)) ([]byte, error) {
	for {
		raw, err := read()
		if err == nil {
			return raw, nil
		}
		timer := time.NewTimer(3 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, errDeploymentBackupStorage
		case <-timer.C:
		}
	}
}

// operationFailed rejects a long-running response that already reports an error.
func operationFailed(response []byte) bool {
	var op struct {
		Done  bool            `json:"done"`
		Error json.RawMessage `json:"error"`
	}
	return json.Unmarshal(response, &op) != nil || len(op.Error) != 0 && string(op.Error) != "null"
}

func (p *approvedPrivateNetwork) verifyBackupTarget(ctx context.Context, common commandContext, r provision.ResourceCreationRequest, class string, response []byte, sent, received time.Time) ([]byte, error) {
	s := p.backup
	c := p.owner.store.read
	switch r.ResourceID {
	case "backup-tag-key", "backup-tag-home", "backup-tag-dr":
		if operationFailed(response) {
			return nil, errDeploymentBackupStorage
		}
		var body provision.BackupTagBody
		_ = json.Unmarshal(r.Body, &body)
		group, parent := "keys", "projects/"+s.number
		if r.ResourceID != "backup-tag-key" {
			group, parent = "values", s.tagKey
		}
		// Absence was proven before the single dispatch; the only matching
		// short name created inside this window is the original resource.
		raw, err := pollBackup(ctx, func() ([]byte, error) {
			var raw []byte
			var err error
			if group == "keys" {
				raw, err = c.readBackupTagKeys(ctx, common, parent, true)
			} else {
				raw, err = c.run(ctx, "original backup tag", globalArguments(common, "resource-manager", "tags", group, "list", "--parent="+parent, "--format=json(name,shortName,createTime)"))
			}
			var rows []struct {
				Name       string    `json:"name"`
				ShortName  string    `json:"shortName"`
				CreateTime time.Time `json:"createTime"`
			}
			if err != nil || decodeNetworkProviderJSON(raw, &rows) != nil {
				return nil, errDeploymentBackupStorage
			}
			for _, row := range rows {
				if row.ShortName == body.ShortName && backupTagID.MatchString(row.Name) && !row.CreateTime.Before(sent.Add(-5*time.Minute)) && !row.CreateTime.After(time.Now().UTC().Add(5*time.Minute)) {
					return []byte(row.Name), nil
				}
			}
			return nil, errDeploymentBackupStorage
		})
		if err != nil {
			return nil, err
		}
		name := string(raw)
		if r.ResourceID == "backup-tag-key" {
			if !strings.HasPrefix(name, "tagKeys/") {
				return nil, errDeploymentBackupStorage
			}
			s.tagKey = name
		} else {
			if !strings.HasPrefix(name, "tagValues/") {
				return nil, errDeploymentBackupStorage
			}
			s.tagValues[class] = name
		}
		return json.Marshal(struct{ Name, Parent, ShortName string }{name, parent, body.ShortName})
	case "backup", "dr-backup":
		var created struct {
			Name        string `json:"name"`
			Generation  string `json:"generation"`
			TimeCreated string `json:"timeCreated"`
			Location    string `json:"location"`
		}
		var body provision.BackupBucketBody
		if json.Unmarshal(response, &created) != nil || json.Unmarshal(r.Body, &body) != nil || created.Name != body.Name {
			return nil, errDeploymentBackupStorage
		}
		generation, err := strconv.ParseInt(created.Generation, 10, 64)
		at, timeErr := time.Parse(time.RFC3339Nano, created.TimeCreated)
		if err != nil || timeErr != nil || generation <= 0 || at.Before(sent.Add(-5*time.Minute)) || at.After(received.Add(5*time.Minute)) || strings.ToLower(created.Location) != body.Location {
			return nil, errDeploymentBackupStorage
		}
		s.buckets[class] = control.BucketDescriptor{Generation: generation, Identity: control.BucketIdentity{Name: body.Name, Project: common.project, Location: body.Location}, TimeCreated: at.UTC()}
		var settings []byte
		for pass := 0; pass < 2; pass++ {
			if settings, err = p.readOriginalBackupBucket(ctx, common, class); err != nil {
				return nil, err
			}
		}
		return json.Marshal(struct {
			Bucket   control.BucketDescriptor
			Settings json.RawMessage
		}{s.buckets[class], settings})
	case "backup-iam", "dr-backup-iam":
		request, err := p.denyRequest(class, "")
		if err != nil {
			return nil, err
		}
		etag, digest, err := compareBackupIAMResponse(response, request)
		if err != nil || etag == s.iam[class+"-prior"] {
			return nil, errDeploymentBackupStorage
		}
		for pass := 0; pass < 2; pass++ {
			if _, err := p.readOriginalBackupBucket(ctx, common, class); err != nil {
				return nil, err
			}
			raw, err := c.run(ctx, "backup bucket policy readback", globalArguments(common, "storage", "buckets", "get-iam-policy", "gs://"+s.buckets[class].Identity.Name, "--format=json"))
			if err != nil {
				return nil, err
			}
			got, gotDigest, err := compareBackupIAM(raw, request)
			if err != nil || got != etag || gotDigest != digest {
				return nil, errDeploymentBackupStorage
			}
		}
		s.iam[class] = etag
		return json.Marshal(struct{ Etag, PolicySHA256 string }{etag, digest})
	case "backup-tag-binding", "dr-backup-tag-binding":
		request, err := p.denyRequest(class, "")
		if err != nil || operationFailed(response) {
			return nil, errDeploymentBackupStorage
		}
		raw, err := pollBackup(ctx, func() ([]byte, error) {
			tags, err := c.observeBackupTags(ctx, common, request)
			if err != nil {
				return nil, err
			}
			return json.Marshal(tags)
		})
		if err != nil {
			return nil, err
		}
		var tags BackupTagObservation
		if json.Unmarshal(raw, &tags) != nil || tags.BindingName != "tagBindings/"+url.PathEscape(tags.Parent)+"/"+s.tagValues[class] {
			return nil, errDeploymentBackupStorage
		}
		return raw, nil
	case "backup-deny", "dr-backup-deny":
		var body provision.BackupDenyBody
		if json.Unmarshal(r.Body, &body) != nil || operationFailed(response) {
			return nil, errDeploymentBackupStorage
		}
		request, err := p.denyRequest(class, body.PolicyID)
		if err != nil {
			return nil, err
		}
		raw, err := pollBackup(ctx, func() ([]byte, error) {
			return c.readCreatedBackupDenyPolicy(ctx, common, body.PolicyID)
		})
		if err != nil {
			return nil, err
		}
		var created struct {
			UID        string    `json:"uid"`
			CreateTime time.Time `json:"createTime"`
		}
		if json.Unmarshal(raw, &created) != nil || !backupUID.MatchString(created.UID) || created.CreateTime.Before(sent.Add(-5*time.Minute)) || created.CreateTime.After(time.Now().UTC().Add(5*time.Minute)) {
			return nil, errDeploymentBackupStorage
		}
		observation, err := c.ObserveBackupDeny(ctx, common.account, request, created.UID)
		if err != nil {
			return nil, err
		}
		s.deny[class] = created.UID
		return json.Marshal(observation)
	}
	return nil, errDeploymentBackupStorage
}

// IAM ListPolicies returns an envelope, not an array. Projecting top-level
// "name" produces null even when policies exist. Keep the pagination marker:
// a partial inventory cannot prove absence.
func backupDenyPolicyAbsent(raw []byte, projectNumber, policyID string) error {
	var envelope map[string]json.RawMessage
	if decodeProviderJSON(raw, &envelope, false) != nil || envelope == nil {
		return errDeploymentBackupStorage
	}
	for key, value := range envelope {
		switch key {
		case "policies":
		case "nextPageToken":
			var token string
			if decodeProviderJSON(value, &token, false) != nil || token != "" {
				return errDeploymentBackupStorage
			}
		default:
			return errDeploymentBackupStorage
		}
	}
	if envelope["policies"] == nil {
		return nil // The API omits the collection when it is empty.
	}
	var rows []map[string]json.RawMessage
	if decodeProviderJSON(envelope["policies"], &rows, false) != nil || rows == nil {
		return errDeploymentBackupStorage
	}
	prefix := "policies/cloudresourcemanager.googleapis.com%2Fprojects%2F" + projectNumber + "/denypolicies/"
	seen := make(map[string]bool)
	for _, row := range rows {
		var name string
		if decodeProviderJSON(row["name"], &name, false) != nil {
			return errDeploymentBackupStorage
		}
		for key, value := range row {
			switch key {
			case "name", "uid", "kind", "displayName", "createTime", "updateTime", "deleteTime", "etag", "managingAuthority":
				var text string
				if decodeProviderJSON(value, &text, false) != nil || (key == "kind" && text != "DenyPolicy") {
					return errDeploymentBackupStorage
				}
			case "annotations":
				var annotations map[string]string
				if decodeProviderJSON(value, &annotations, false) != nil || annotations == nil {
					return errDeploymentBackupStorage
				}
			default:
				return errDeploymentBackupStorage
			}
		}
		id := strings.TrimPrefix(name, prefix)
		if !strings.HasPrefix(name, prefix) || !backupPolicyID.MatchString(id) || seen[name] || id == policyID {
			return errDeploymentBackupStorage
		}
		seen[name] = true
	}
	return nil
}

func (c *ReadClient) readCreatedBackupDenyPolicy(ctx context.Context, common commandContext, id string) ([]byte, error) {
	if c.googleIdentity != nil {
		return c.readBackupDenyPolicy(ctx, common, id)
	}
	return c.run(ctx, "original backup deny policy", globalArguments(common, "iam", "policies", "get", id, "--attachment-point=cloudresourcemanager.googleapis.com/projects/"+common.projectNumber, "--kind=denypolicies", "--format=json"))
}
