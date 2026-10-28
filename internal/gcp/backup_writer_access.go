// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/runner"
	"net/url"
	"slices"
	"strings"
	"time"
)

type backupWriterPolicyWire struct {
	Name   string            `json:"name"`
	Deny   string            `json:"deny"`
	Policy json.RawMessage   `json:"policy"`
	Rules  []json.RawMessage `json:"rules"`
}
type backupWriterResourceWire struct {
	Resource string            `json:"resource"`
	Deny     string            `json:"deny"`
	Policies []json.RawMessage `json:"policies"`
}
type backupWriterAccessWire struct {
	Evaluation         json.RawMessage   `json:"evaluation"`
	PermissionDeniable bool              `json:"permissionDeniable"`
	Resources          []json.RawMessage `json:"resources"`
}

// A separate explanation, never a relabeled provider decision. Only the
// original opposite-class object's delete rule may have its missing tag
// condition resolved. The original own-writer exception must match explicitly;
// every unrelated deny policy must already be determinate.
type backupWriterNoDeny struct {
	Source                    string
	OwnPolicy, OtherPolicy    BackupDenyObservation
	OwnWriterExceptionMatched bool
	OtherConditionValue       bool
	Explanation               backupWriterAccessWire
}

func backupWriterUnknownDeny(s string) bool {
	return s == "DENY_ACCESS_STATE_UNKNOWN_INFO" || s == "DENY_ACCESS_STATE_UNKNOWN_CONDITIONAL"
}
func backupWriterUnresolvedGrant(d projectIAMDecision) bool {
	return (d.Overall == "UNKNOWN_INFO" || d.Overall == "UNKNOWN_CONDITIONAL") &&
		d.Allow == "ALLOW_ACCESS_STATE_GRANTED" && backupWriterUnknownDeny(d.Deny) &&
		(d.Boundary == "PAB_ACCESS_STATE_ALLOWED" || d.Boundary == "PAB_ACCESS_STATE_NOT_ENFORCED")
}
func backupWriterExactObject(raw []byte, keys string) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != len(strings.Fields(keys)) {
		return false
	}
	for _, key := range strings.Fields(keys) {
		if _, ok := fields[key]; !ok {
			return false
		}
	}
	return true
}
func backupWriterRule(raw []byte) (backupDenyRuleExplanation, bool) {
	var x backupDenyRuleExplanation
	ok := backupWriterExactObject(raw, "deny permission principal exceptionPermission exceptionPrincipal condition conditionExplanation") &&
		backupAuditExactJSON(raw, "deny permission principal exceptionPermission exceptionPrincipal condition conditionExplanation value errors evaluationStates start end") &&
		decodeProviderJSON(raw, &x, false) == nil
	permission := func(v string) bool {
		return slices.Contains([]string{"", "PERMISSION_PATTERN_MATCHING_STATE_UNSPECIFIED", "PERMISSION_PATTERN_MATCHED", "PERMISSION_PATTERN_NOT_MATCHED"}, v)
	}
	membership := func(v string) bool {
		return slices.Contains([]string{"", "MEMBERSHIP_MATCHING_STATE_UNSPECIFIED", "MEMBERSHIP_MATCHED", "MEMBERSHIP_NOT_MATCHED", "MEMBERSHIP_UNKNOWN_INFO", "MEMBERSHIP_UNKNOWN_UNSUPPORTED"}, v)
	}
	ok = ok && permission(x.Permission) && permission(x.ExceptionPermission) && membership(x.Principal) && membership(x.ExceptionPrincipal)
	return x, ok
}
func backupWriterRuleCondition(x backupDenyRuleExplanation, expression string, expected bool) bool {
	c := x.ConditionExplanation
	empty := len(c.Value) == 0 && len(c.Errors) == 0 && len(c.EvaluationStates) == 0
	if x.Condition != "" && x.Condition != expression {
		return false
	}
	if empty {
		return true
	}
	if x.Condition != expression || len(c.Errors) != 0 || len(c.EvaluationStates) != 1 {
		return false
	}
	literal := "false"
	if expected {
		literal = "true"
	}
	agrees := func(v json.RawMessage) bool { return len(v) == 0 || string(v) == literal }
	v := c.EvaluationStates[0]
	return agrees(c.Value) && agrees(v.Value) && len(v.Errors) == 0 && v.Start == 0 && v.End == len(expression)
}

func backupWriterMissingCondition(c backupConditionEvaluation, expression string) bool {
	if len(c.Value) != 0 || len(c.Errors) != 0 || len(c.EvaluationStates) != 1 {
		return false
	}
	v := c.EvaluationStates[0]
	return v.Start == 0 && v.End == len(expression) && len(v.Value) == 0 && len(v.Errors) == 0
}
func backupWriterOriginalPolicy(raw []byte, r BackupDenyRequest, original BackupDenyObservation, uid string, now time.Time) bool {
	p, err := RenderBackupDenyPolicy(r)
	if err != nil || original.UID != uid || original.ObservedAt.IsZero() || now.Before(original.ObservedAt) {
		return false
	}
	got, err := p.Compare(raw, uid, now)
	if err != nil {
		return false
	}
	got.ObservedAt, got.Tags = original.ObservedAt, original.Tags
	if got != original {
		return false
	}
	target, err := backupTarget(r)
	if err != nil {
		return false
	}
	parent := "//storage.googleapis.com/projects/_/buckets/" + target.bucket
	tag := original.Tags
	return tag.KeyID == r.TagKeyID && tag.ValueID == r.TagValueID && tag.Parent == parent &&
		tag.Location == target.location && tag.BindingName == "tagBindings/"+url.PathEscape(parent)+"/"+r.TagValueID &&
		storageSHA256Pattern.MatchString(tag.SHA256) && iamEtagPattern.MatchString(tag.KeyEtag) && iamEtagPattern.MatchString(tag.ValueEtag)
}

// Deny explanations include every evaluated ancestor and policy. Reject hidden,
// absent, duplicate or otherwise unresolved entries; inspecting just the two
// selected policies would not prove that no other policy denies the writer.
func parseBackupWriterNoDeny(raw []byte, target sdkBackupDenyAccessTarget, r BackupConfigurationRequest, configuration backupConfigurationSnapshot, now time.Time) (backupAccessDecision, *backupWriterNoDeny, error) {
	fail := func() (backupAccessDecision, *backupWriterNoDeny, error) {
		return backupAccessDecision{}, nil, errBackupDeny
	}
	var w backupWriterAccessWire
	if !target.valid() || target.OtherPolicyName == "" || validateBackupConfiguration(r) != nil ||
		target.Project != r.Home.Configuration.Project() || target.ProjectNumber != r.Home.ProjectNumber ||
		configuration.ManifestSHA256 != r.Home.Configuration.Revision() || now.IsZero() ||
		len(raw) > 128<<10 || !backupWriterExactObject(raw, "evaluation permissionDeniable resources") ||
		decodeProviderJSON(raw, &w, false) != nil || !w.PermissionDeniable || len(w.Resources) == 0 || len(w.Resources) > 32 {
		return fail()
	}
	probes, err := backupAccessProbes(target.Account, r)
	if err != nil {
		return fail()
	}
	found := false
	for _, p := range probes {
		if p.Expectation == backupAccessGranted && p.Probe.Permission == "storage.objects.delete" && p.Probe == target.Probe {
			found = true
		}
	}
	if !found {
		return fail()
	}
	evaluation, err := parseIAMContextWire(w.Evaluation, target.sdkIAMContextTarget)
	if err != nil || !backupWriterUnresolvedGrant(evaluation.Decision) {
		return fail()
	}
	own, other := r.Home, r.DR
	ownOriginal, otherOriginal := configuration.Home.Deny, configuration.DR.Deny
	ownUID, otherUID := r.HomePolicyUID, r.DRPolicyUID
	if target.Probe.StepID == BackupDR {
		own, other = other, own
		ownOriginal, otherOriginal = otherOriginal, ownOriginal
		ownUID, otherUID = otherUID, ownUID
	}
	ownPolicy, err := RenderBackupDenyPolicy(own)
	if err != nil {
		return fail()
	}
	otherPolicy, err := RenderBackupDenyPolicy(other)
	if err != nil || target.PolicyName != ownPolicy.Name() || target.OtherPolicyName != otherPolicy.Name() {
		return fail()
	}
	// A directly attached value overrides inheritance, and a resource has at
	// most one value for a key. This is a false match for this one exact key,
	// not an inference that a resource has no other tags.
	// https://docs.cloud.google.com/resource-manager/docs/tags/tags-creating-and-managing
	// https://docs.cloud.google.com/resource-manager/docs/tags/tags-overview
	if own.TagKeyID != other.TagKeyID || own.TagValueID == other.TagValueID {
		return fail()
	}
	projectResource := "//cloudresourcemanager.googleapis.com/projects/" + r.Home.ProjectNumber
	seenResources, seenPolicies := map[string]bool{}, map[string]bool{}
	resolved, crossResolved := 0, 0
	for _, resourceRaw := range w.Resources {
		var resource backupWriterResourceWire
		if !backupWriterExactObject(resourceRaw, "resource deny policies") || decodeProviderJSON(resourceRaw, &resource, false) != nil ||
			seenResources[resource.Resource] || resource.Policies == nil || len(resource.Policies) > 500 {
			return fail()
		}
		name := strings.TrimPrefix(resource.Resource, "//cloudresourcemanager.googleapis.com/")
		parts := strings.Split(name, "/")
		if len(parts) != 2 || !iamUniqueIDPattern.MatchString(parts[1]) ||
			(parts[0] != "projects" && parts[0] != "folders" && parts[0] != "organizations") ||
			(parts[0] == "projects" && resource.Resource != projectResource) {
			return fail()
		}
		if resource.Resource != "//cloudresourcemanager.googleapis.com/"+name {
			return fail()
		}
		seenResources[resource.Resource] = true
		resourceResolved := 0
		for _, policyRaw := range resource.Policies {
			var policy backupWriterPolicyWire
			if !backupWriterExactObject(policyRaw, "name deny policy rules") || decodeProviderJSON(policyRaw, &policy, false) != nil ||
				policy.Rules == nil || seenPolicies[policy.Name] {
				return fail()
			}
			prefix := "policies/" + strings.ReplaceAll(strings.TrimPrefix(resource.Resource, "//"), "/", "%2F") + "/denypolicies/"
			if !strings.HasPrefix(policy.Name, prefix) || !backupPolicyID.MatchString(strings.TrimPrefix(policy.Name, prefix)) {
				return fail()
			}
			seenPolicies[policy.Name] = true
			switch policy.Name {
			case target.PolicyName:
				expression := "resource.matchTagId('" + own.TagKeyID + "', '" + own.TagValueID + "')"
				if resource.Resource != projectResource || (policy.Deny != "DENY_ACCESS_STATE_NOT_DENIED" && !backupWriterUnknownDeny(policy.Deny)) || len(policy.Rules) != 2 ||
					!backupWriterOriginalPolicy(policy.Policy, own, ownOriginal, ownUID, now) {
					return fail()
				}
				bucketRule, ok := backupWriterRule(policy.Rules[0])
				if !ok || bucketRule.Deny != "DENY_ACCESS_STATE_NOT_DENIED" || bucketRule.Permission != "PERMISSION_PATTERN_NOT_MATCHED" || !backupWriterRuleCondition(bucketRule, expression, true) {
					return fail()
				}
				x, ok := backupWriterRule(policy.Rules[1])
				// The original rendered policy excepts exactly this class writer.
				// A matched exception makes its tag condition irrelevant. Even
				// here, contradictory explicit denial or unknown membership fails.
				if !ok || (x.Deny != "DENY_ACCESS_STATE_NOT_DENIED" && !backupWriterUnknownDeny(x.Deny)) ||
					x.Permission != "PERMISSION_PATTERN_MATCHED" || x.Principal != "MEMBERSHIP_MATCHED" ||
					x.ExceptionPermission != "PERMISSION_PATTERN_NOT_MATCHED" || x.ExceptionPrincipal != "MEMBERSHIP_MATCHED" ||
					backupWriterUnknownDeny(policy.Deny) != backupWriterUnknownDeny(x.Deny) || !backupWriterRuleCondition(x, expression, true) {
					return fail()
				}
				if backupWriterUnknownDeny(policy.Deny) {
					resourceResolved++
				}
			case target.OtherPolicyName:
				expression := "resource.matchTagId('" + other.TagKeyID + "', '" + other.TagValueID + "')"
				if resource.Resource != projectResource || !backupWriterUnknownDeny(policy.Deny) || len(policy.Rules) != 2 ||
					!backupWriterOriginalPolicy(policy.Policy, other, otherOriginal, otherUID, now) {
					return fail()
				}
				bucketRule, ok := backupWriterRule(policy.Rules[0])
				if !ok || bucketRule.Deny != "DENY_ACCESS_STATE_NOT_DENIED" || bucketRule.Permission != "PERMISSION_PATTERN_NOT_MATCHED" || !backupWriterRuleCondition(bucketRule, expression, false) {
					return fail()
				}
				x, ok := backupWriterRule(policy.Rules[1])
				if !ok || !backupWriterUnknownDeny(x.Deny) || x.Permission != "PERMISSION_PATTERN_MATCHED" ||
					x.Principal != "MEMBERSHIP_MATCHED" || x.ExceptionPermission != "PERMISSION_PATTERN_NOT_MATCHED" ||
					x.ExceptionPrincipal != "MEMBERSHIP_NOT_MATCHED" || x.Condition != expression ||
					!backupWriterMissingCondition(x.ConditionExplanation, expression) {
					return fail()
				}
				resourceResolved++
				crossResolved++
			default:
				// Retain every other policy's name and decision, but no unrelated
				// policy members. An unresolved or redacted policy stops the proof.
				if policy.Deny != "DENY_ACCESS_STATE_NOT_DENIED" || !bytes.Equal(bytes.TrimSpace(policy.Policy), []byte("null")) || len(policy.Rules) != 0 {
					return fail()
				}
			}
		}
		if resourceResolved == 0 && resource.Deny != "DENY_ACCESS_STATE_NOT_DENIED" ||
			resourceResolved != 0 && !backupWriterUnknownDeny(resource.Deny) {
			return fail()
		}
		resolved += resourceResolved
	}
	if crossResolved != 1 || resolved < 1 || resolved > 2 || !seenPolicies[target.PolicyName] || !seenPolicies[target.OtherPolicyName] {
		return fail()
	}
	d := evaluation.Decision
	proof := &backupWriterNoDeny{Source: "original-cross-class-policy-and-regional-tag-v1", OwnPolicy: ownOriginal, OtherPolicy: otherOriginal, OwnWriterExceptionMatched: true, OtherConditionValue: false, Explanation: w}
	return backupAccessDecision{d.Overall, d.Allow, d.Deny, d.Boundary, evaluation}, proof, nil
}

func (reader backupAccessReader) readBackupWriterDecision(ctx context.Context, probe backupAccessProbe, r BackupConfigurationRequest, configuration backupConfigurationSnapshot) (backupAccessDecision, *backupWriterNoDeny, error) {
	fail := func() (backupAccessDecision, *backupWriterNoDeny, error) {
		return backupAccessDecision{}, nil, errBackupDeny
	}
	if probe.Expectation != backupAccessGranted || probe.Probe.Permission != "storage.objects.delete" {
		return fail()
	}
	wire, err := reader.readDecisionWire(ctx, probe)
	if err != nil {
		return fail()
	}
	d := wire.Decision
	if backupAccessMatches(d, backupAccessGranted) {
		return backupAccessDecision{d.Overall, d.Allow, d.Deny, d.Boundary, wire}, nil, nil
	}
	if !backupWriterUnresolvedGrant(d) {
		return fail()
	}
	own, other := r.Home, r.DR
	if probe.Probe.StepID == BackupDR {
		own, other = other, own
	}
	ownPolicy, err := RenderBackupDenyPolicy(own)
	if err != nil {
		return fail()
	}
	otherPolicy, err := RenderBackupDenyPolicy(other)
	if err != nil {
		return fail()
	}
	target := sdkBackupDenyAccessTarget{sdkIAMContextTarget: sdkIAMContextTarget{Account: reader.common.account, Project: reader.common.project, ProjectNumber: reader.common.projectNumber, Probe: probe.Probe}, PolicyName: ownPolicy.Name(), OtherPolicyName: otherPolicy.Name()}
	var raw runner.Result
	if reader.client.googleIdentity != nil {
		raw, err = reader.googleBackupDenyAccess(ctx, target)
	} else {
		raw, err = reader.client.boundary.runSDKBackupDenyAccess(ctx, reader.request, reader.runtime, target)
	}
	if err != nil || ctx.Err() != nil || raw.Stderr.String() != "" {
		return fail()
	}
	return parseBackupWriterNoDeny(raw.Stdout, target, r, configuration, reader.client.clock().UTC())
}
