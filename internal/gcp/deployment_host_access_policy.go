// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"regexp"
	"slices"
	"strings"
)

func (p *approvedPrivateNetwork) prepareHostRole(ctx context.Context, common commandContext, s *deploymentHostAccessStage, r provision.ResourceCreationRequest) error {
	if json.Unmarshal(r.Body, &s.roleRequest) != nil {
		return errHostAccess
	}
	raw, err := p.owner.store.read.run(ctx, "host role absence", globalArguments(common, "iam", "roles", "list", "--show-deleted", "--format=json(name,etag,deleted)"))
	var rows []struct {
		Name    string `json:"name"`
		Etag    string `json:"etag"`
		Deleted bool   `json:"deleted"`
	}
	if err != nil || decodeNetworkProviderJSON(raw, &rows) != nil || rows == nil {
		return errHostAccess
	}
	seen := map[string]bool{}
	wanted := "projects/" + common.project + "/roles/" + s.roleRequest.RoleID
	for _, row := range rows {
		if !strings.HasPrefix(row.Name, "projects/"+common.project+"/roles/") || !iamRoleNamePattern.MatchString(row.Name) || !iamEtagPattern.MatchString(row.Etag) || seen[row.Name] || row.Name == wanted {
			return errHostAccess
		}
		seen[row.Name] = true
	}
	return nil
}
func (p *approvedPrivateNetwork) matchHostRole(s *deploymentHostAccessStage, raw []byte) (IAMRoleObservation, error) {
	r := s.roleRequest
	observed, err := iamParseRole(raw, p.instanceTarget.Project, r.RoleID)
	if err != nil || !iamRoleMatches(observed, IAMRoleDefinition{ID: r.RoleID, Title: r.Role.Title, Description: r.Role.Description, Stage: r.Role.Stage, Permissions: r.Role.IncludedPermissions}) {
		return IAMRoleObservation{}, errHostAccess
	}
	return observed, nil
}
func (p *approvedPrivateNetwork) readOriginalHostRoleUncached(ctx context.Context, common commandContext, s *deploymentHostAccessStage) ([]byte, error) {
	reader := p.owner.store.read
	var raw []byte
	var err error
	if reader.googleIdentity != nil {
		raw, err = reader.googleCustomRole(ctx, common, s.roleRequest.RoleID)
	} else {
		raw, err = reader.run(ctx, "original host role", iamRoleDescribeArguments(common, s.roleRequest.RoleID).arguments)
	}
	if err != nil {
		return nil, err
	}
	observed, err := p.matchHostRole(s, raw)
	if err != nil {
		return nil, err
	}
	canonical, _ := json.Marshal(observed)
	if !bytes.Equal(canonical, s.roleJSON) {
		return nil, errHostAccess
	}
	return canonical, nil
}
func (p *approvedPrivateNetwork) verifyHostRole(ctx context.Context, common commandContext, s *deploymentHostAccessStage, response []byte) ([]byte, error) {
	original, err := p.matchHostRole(s, response)
	if err != nil {
		return nil, err
	}
	s.role = original
	s.roleJSON, _ = json.Marshal(original)
	for pass := 0; pass < 2; pass++ {
		if _, err := p.readOriginalHostRole(ctx, common, s); err != nil {
			return bytes.Clone(s.roleJSON), err
		}
	}
	return bytes.Clone(s.roleJSON), nil
}
func hostReadBindingSpec(project string, b provision.HostReadBindingBody) (IAMBindingSpec, error) {
	if len(b.Members) != 1 || !strings.HasPrefix(b.Members[0], "serviceAccount:") || !strings.HasSuffix(b.Members[0], "@"+project+".iam.gserviceaccount.com") || !strings.HasPrefix(b.Role, "projects/"+project+"/roles/ctrldbHostRead_") || !iamRoleNamePattern.MatchString(b.Role) || !iamMemberValuePattern.MatchString(b.Members[0]) || b.Condition.Title != "ctrldb-host-resource-observer" || !provisionedNetworkDescription.MatchString(b.Condition.Description) || !validHostReadCondition(project, b.Condition.Expression) {
		return IAMBindingSpec{}, errHostAccess
	}
	return IAMBindingSpec{Target: IAMBindingTargetProject, Project: project, Resource: project, Role: b.Role, Member: b.Members[0], Condition: &IAMCondition{Title: b.Condition.Title, Description: b.Condition.Description, Expression: b.Condition.Expression}}, nil
}
func hostReadMergedPolicy(project string, raw, binding []byte) (iamPolicy, iamPolicy, error) {
	var b provision.HostReadBindingBody
	if decodeProviderJSON(binding, &b, false) != nil {
		return iamPolicy{}, iamPolicy{}, errHostAccess
	}
	canonical, _ := json.Marshal(b)
	if !bytes.Equal(canonical, binding) {
		return iamPolicy{}, iamPolicy{}, errHostAccess
	}
	spec, err := hostReadBindingSpec(project, b)
	if err != nil {
		return iamPolicy{}, iamPolicy{}, err
	}
	before, err := iamParsePolicy(raw)
	if err != nil {
		return iamPolicy{}, iamPolicy{}, err
	}
	for _, existing := range before.Bindings {
		if existing.Role == spec.Role || slices.Contains(existing.Members, spec.Member) {
			return iamPolicy{}, iamPolicy{}, errHostAccess
		}
	}
	wanted, added := iamPolicyWithBindings(before, []IAMBindingSpec{spec})
	if len(added) != 1 {
		return iamPolicy{}, iamPolicy{}, errHostAccess
	}
	wanted.Version = 3
	return before, wanted, nil
}
func (p *approvedPrivateNetwork) prepareHostBinding(ctx context.Context, common commandContext, r provision.ResourceCreationRequest, pass int, target *sdkHostAccessTarget) error {
	if _, err := p.readOriginalHostRole(ctx, common, p.hostAccess); err != nil {
		return err
	}
	raw, err := p.owner.store.read.run(ctx, "host access project policy", iamProjectPolicyGetArguments(common).arguments)
	if err != nil {
		return err
	}
	before, wanted, err := hostReadMergedPolicy(common.project, raw, r.Body)
	if err != nil {
		return err
	}
	s := p.hostAccess
	if pass > 0 && (before.Etag != s.priorPolicy.Etag || before.Version != s.priorPolicy.Version || !iamEqualPolicyBindings(before, s.priorPolicy)) {
		return errHostAccess
	}
	s.priorPolicy, s.wantedPolicy = before, wanted
	if json.Unmarshal(r.Body, &s.binding) != nil || s.binding.Role != s.role.Name {
		return errHostAccess
	}
	target.Body, err = iamRenderPolicyDocument(wanted)
	target.PriorPolicy = bytes.Clone(raw)
	target.Binding = bytes.Clone(r.Body)
	return err
}

// verifyHostBinding checks the host-read grant against the newest project
// policy CtrlDB itself verified: the host-read binding result, or later the
// host-metrics binding result, which was prepared from exactly that policy.
func (p *approvedPrivateNetwork) verifyHostBinding(ctx context.Context, common commandContext, response []byte, policy *deploymentHostAccessStage) ([]byte, error) {
	s := p.hostAccess
	if s == nil || policy == nil || (policy != s && policy != p.hostMetrics) {
		return nil, errHostAccess
	}
	result, err := iamParseProjectPolicyResponse(response)
	if err != nil || result.Etag == policy.priorPolicy.Etag || result.Version != 3 || !iamEqualPolicyBindings(result, policy.wantedPolicy) {
		return nil, errHostAccess
	}
	canonical, err := iamRenderPolicyDocument(result)
	if err != nil {
		return nil, err
	}
	for pass := 0; pass < 2; pass++ {
		if _, err := p.readOriginalHostRole(ctx, common, s); err != nil {
			return canonical, err
		}
		raw, err := p.owner.store.read.run(ctx, "host access binding readback", iamProjectPolicyGetArguments(common).arguments)
		if err != nil {
			return canonical, err
		}
		readback, err := iamParsePolicy(raw)
		if err != nil || readback.Etag != result.Etag || readback.Version != result.Version || !iamEqualPolicyBindings(readback, result) {
			return canonical, errHostAccess
		}
	}
	reader, err := p.owner.store.read.prepareBackupAccessReader(ctx, common)
	if err != nil {
		return canonical, err
	}
	principal := strings.TrimPrefix(s.binding.Members[0], "serviceAccount:")
	var probes []backupAccessProbe
	for _, resource := range []struct{ kind, id, permission string }{{"Instance", p.instanceSubmission.instanceName, "compute.instances.get"}, {"Disk", p.disks["boot-disk"].submission.diskName, "compute.disks.get"}, {"Disk", p.disks["data-disk"].submission.diskName, "compute.disks.get"}} {
		collection := "disks"
		if resource.kind == "Instance" {
			collection = "instances"
		}
		name := "projects/" + common.project + "/zones/" + common.zone + "/" + collection + "/" + resource.id
		probes = append(probes, backupAccessProbe{Probe: IAMProbe{StepID: "host-read-binding", Principal: principal, Permission: resource.permission, FullResourceName: "//compute.googleapis.com/" + name, ResourceName: name, ResourceService: "compute.googleapis.com", ResourceType: "compute.googleapis.com/" + resource.kind}, Expectation: backupAccessGranted})
	}
	// Troubleshooter cannot authoritatively evaluate object permissions using a
	// bucket full resource name. The exact lock read is checked as the attached
	// VM identity immediately before every deployment host command instead.
	bucket := "projects/_/buckets/" + p.owner.store.original.Identity.Name
	probes = append(probes, backupAccessProbe{Probe: IAMProbe{StepID: "host-read-binding", Principal: principal, Permission: "storage.buckets.get", FullResourceName: "//storage.googleapis.com/" + bucket, ResourceName: bucket, ResourceService: "storage.googleapis.com", ResourceType: "storage.googleapis.com/Bucket"}, Expectation: backupAccessGranted})
	var previous []byte
	for pass := 0; pass < 2; pass++ {
		decisions, err := reader.readDecisions(ctx, probes)
		if err != nil {
			return canonical, err
		}
		raw, _ := json.Marshal(decisions)
		if pass > 0 && !bytes.Equal(raw, previous) {
			return canonical, errHostAccess
		}
		previous = raw
	}
	return json.Marshal(struct {
		Policy, Permissions json.RawMessage
		ObjectAccessCheck   string
	}{canonical, previous, "required-as-attached-identity-before-each-host-command"})
}

var hostReadQuoted = regexp.MustCompile(`'([^']*)'`)

func validHostReadCondition(project, expression string) bool {
	matches := hostReadQuoted.FindAllStringSubmatch(expression, -1)
	if len(matches) != 11 {
		return false
	}
	values := make([]string, 11)
	for i, m := range matches {
		values[i] = m[1]
	}
	if values[0] != "compute.googleapis.com" || values[1] != "compute.googleapis.com/Instance" || values[3] != "compute.googleapis.com/Disk" {
		return false
	}
	vm := strings.Split(values[2], "/")
	boot := strings.Split(values[4], "/")
	data := strings.Split(values[5], "/")
	if len(vm) != 6 || len(boot) != 6 || len(data) != 6 || vm[0] != "projects" || vm[1] != project || vm[2] != "zones" || !hostDiskZonePattern.MatchString(vm[3]) || vm[4] != "instances" || !networkNamePattern.MatchString(vm[5]) {
		return false
	}
	for _, disk := range [][]string{boot, data} {
		if !slices.Equal(disk[:4], vm[:4]) || disk[4] != "disks" || !networkNamePattern.MatchString(disk[5]) {
			return false
		}
	}
	if boot[5] != vm[5]+"-boot" || boot[5] == data[5] {
		return false
	}
	expected := "resource.service == 'compute.googleapis.com' && ((resource.type == 'compute.googleapis.com/Instance' && resource.name == '" + values[2] + "') || (resource.type == 'compute.googleapis.com/Disk' && resource.name in ['" + values[4] + "', '" + values[5] + "']))"
	if values[6] != "storage.googleapis.com" || values[7] != "storage.googleapis.com/Bucket" || values[9] != "storage.googleapis.com/Object" {
		return false
	}
	bucket := strings.TrimPrefix(values[8], "projects/_/buckets/")
	if values[8] != "projects/_/buckets/"+bucket || !storageBucketNamePattern.MatchString(bucket) {
		return false
	}
	prefix := values[8] + "/objects/locks/"
	environment := strings.TrimSuffix(strings.TrimPrefix(values[10], prefix), ".json")
	lock, err := control.LockObjectName(environment)
	if err != nil || values[10] != values[8]+"/objects/"+lock.String() {
		return false
	}
	expected = "(" + expected + ") || (resource.service == 'storage.googleapis.com' && ((resource.type == 'storage.googleapis.com/Bucket' && resource.name == '" + values[8] + "') || (resource.type == 'storage.googleapis.com/Object' && resource.name == '" + values[10] + "')))"
	return expression == expected
}
