// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
)

// Every protected environment keeps two deny policies on its project, each
// bound by a condition to the tag on its own buckets. They outlive a lost
// server by design. For a bucket of any other environment the Troubleshooter
// does not evaluate that condition: it reports the rule, and so the whole
// answer, as unknown (live recovery, 2 January 2027). Google's list of the
// bucket's effective tags settles it. A rule whose tag key is not on that list
// cannot match. Anything else that is unknown stays a refusal.

// tagMatchCondition is the only condition that effective tags can decide.
var tagMatchCondition = regexp.MustCompile(`^resource\.matchTagId\('(tagKeys/[0-9]{1,30})', '(tagValues/[0-9]{1,30})'\)$`)

// unrelatedTagDeny reports whether every undecided rule of a deny policy
// matches only a tag key that the bucket does not have. tags are the bucket's
// effective tags by key; nil means that they were not read.
func unrelatedTagDeny(policy backupWriterPolicyWire, tags map[string]string) bool {
	if tags == nil || !backupWriterUnknownDeny(policy.Deny) || !bytes.Equal(bytes.TrimSpace(policy.Policy), []byte("null")) || len(policy.Rules) == 0 {
		return false
	}
	unknown := 0
	for _, raw := range policy.Rules {
		x, ok := backupWriterRule(raw)
		if !ok {
			return false
		}
		if x.Deny == "DENY_ACCESS_STATE_NOT_DENIED" {
			continue
		}
		condition := tagMatchCondition.FindStringSubmatch(x.Condition)
		if !backupWriterUnknownDeny(x.Deny) || condition == nil || !backupWriterMissingCondition(x.ConditionExplanation, x.Condition) {
			return false
		}
		if _, carried := tags[condition[1]]; carried {
			return false
		}
		unknown++
	}
	return unknown != 0
}

// leavesOtherDenyOpen reports whether the explanation holds an undecided but
// explained policy that is neither of the target's own. It admits nothing.
func leavesOtherDenyOpen(raw []byte, target sdkBackupDenyAccessTarget) bool {
	var w backupWriterAccessWire
	if decodeProviderJSON(raw, &w, false) != nil {
		return false
	}
	for _, resourceRaw := range w.Resources {
		var resource backupWriterResourceWire
		if decodeProviderJSON(resourceRaw, &resource, false) != nil {
			return false
		}
		for _, policyRaw := range resource.Policies {
			var policy backupWriterPolicyWire
			if decodeProviderJSON(policyRaw, &policy, false) != nil {
				return false
			}
			if policy.Name != target.PolicyName && policy.Name != target.OtherPolicyName && backupWriterUnknownDeny(policy.Deny) && len(policy.Rules) != 0 {
				return true
			}
		}
	}
	return false
}

// denyExplanationResource parses one evaluated ancestor and checks its name.
func denyExplanationResource(raw []byte, projectResource string) (backupWriterResourceWire, bool) {
	var resource backupWriterResourceWire
	if !backupWriterExactObject(raw, "resource deny policies") || decodeProviderJSON(raw, &resource, false) != nil || resource.Policies == nil || len(resource.Policies) > 500 {
		return resource, false
	}
	name := strings.TrimPrefix(resource.Resource, "//cloudresourcemanager.googleapis.com/")
	parts := strings.Split(name, "/")
	return resource, len(parts) == 2 && iamUniqueIDPattern.MatchString(parts[1]) &&
		(parts[0] == "projects" || parts[0] == "folders" || parts[0] == "organizations") &&
		(parts[0] != "projects" || resource.Resource == projectResource) &&
		resource.Resource == "//cloudresourcemanager.googleapis.com/"+name
}

// denyExplanationPolicy parses one policy attached to that ancestor.
func denyExplanationPolicy(raw []byte, resource string) (backupWriterPolicyWire, bool) {
	var policy backupWriterPolicyWire
	if !backupWriterExactObject(raw, "name deny policy rules") || decodeProviderJSON(raw, &policy, false) != nil || policy.Rules == nil {
		return policy, false
	}
	prefix := "policies/" + strings.ReplaceAll(strings.TrimPrefix(resource, "//"), "/", "%2F") + "/denypolicies/"
	return policy, strings.HasPrefix(policy.Name, prefix) && backupPolicyID.MatchString(strings.TrimPrefix(policy.Name, prefix))
}

// bucketGrantBesideOthers is why a grant counts although the provider's
// overall state is unknown. It is kept beside that state, never in its place.
type bucketGrantBesideOthers struct {
	Source        string
	Unrelated     []string
	EffectiveTags map[string]string
}

func parseBucketGrantBesideOthers(raw []byte, target sdkBackupDenyAccessTarget, tags map[string]string) (backupAccessDecision, *bucketGrantBesideOthers, error) {
	fail := func() (backupAccessDecision, *bucketGrantBesideOthers, error) {
		return backupAccessDecision{}, nil, errBackupDeny
	}
	var w backupWriterAccessWire
	if !target.valid() || !target.Unselected || tags == nil || len(raw) > 128<<10 || !backupWriterExactObject(raw, "evaluation permissionDeniable resources") ||
		decodeProviderJSON(raw, &w, false) != nil || !w.PermissionDeniable || len(w.Resources) == 0 || len(w.Resources) > 32 {
		return fail()
	}
	evaluation, err := parseIAMContextWire(w.Evaluation, target.sdkIAMContextTarget)
	if err != nil || !backupWriterUnresolvedGrant(evaluation.Decision) {
		return fail()
	}
	projectResource := "//cloudresourcemanager.googleapis.com/projects/" + target.ProjectNumber
	seen := map[string]bool{}
	var unrelated []string
	for _, resourceRaw := range w.Resources {
		resource, ok := denyExplanationResource(resourceRaw, projectResource)
		if !ok || seen[resource.Resource] {
			return fail()
		}
		seen[resource.Resource] = true
		settled := 0
		for _, policyRaw := range resource.Policies {
			policy, ok := denyExplanationPolicy(policyRaw, resource.Resource)
			if !ok || seen[policy.Name] {
				return fail()
			}
			seen[policy.Name] = true
			if policy.Deny == "DENY_ACCESS_STATE_NOT_DENIED" {
				continue
			}
			if !unrelatedTagDeny(policy, tags) {
				return fail()
			}
			settled++
			unrelated = append(unrelated, policy.Name)
		}
		if (settled == 0 && resource.Deny != "DENY_ACCESS_STATE_NOT_DENIED") || (settled != 0 && !backupWriterUnknownDeny(resource.Deny)) {
			return fail()
		}
	}
	if len(unrelated) == 0 {
		return fail()
	}
	slices.Sort(unrelated)
	d := evaluation.Decision
	return backupAccessDecision{d.Overall, d.Allow, d.Deny, d.Boundary, evaluation}, &bucketGrantBesideOthers{Source: "deny-explanation-and-effective-tags-v1", Unrelated: unrelated, EffectiveTags: tags}, nil
}

// readBucketGrant reads one create-time permission on a new backup bucket. An
// answer that is unknown only because of other environments' deny policies is
// settled by the bucket's effective tags.
func (r backupAccessReader) readBucketGrant(ctx context.Context, probe backupAccessProbe, bucket, location string) (backupAccessDecision, *bucketGrantBesideOthers, error) {
	fail := func() (backupAccessDecision, *bucketGrantBesideOthers, error) {
		return backupAccessDecision{}, nil, errBackupDeny
	}
	wire, err := r.readDecisionWire(ctx, probe)
	if err != nil || probe.Expectation != backupAccessGranted {
		return fail()
	}
	d := wire.Decision
	if backupAccessMatches(d, backupAccessGranted) {
		return backupAccessDecision{d.Overall, d.Allow, d.Deny, d.Boundary, wire}, nil, nil
	}
	target := sdkBackupDenyAccessTarget{sdkIAMContextTarget: sdkIAMContextTarget{Account: r.common.account, Project: r.common.project, ProjectNumber: r.common.projectNumber, Probe: probe.Probe}, Unselected: true}
	if !backupWriterUnresolvedGrant(d) || !target.valid() || probe.Probe.ResourceName != "projects/_/buckets/"+bucket {
		return fail()
	}
	raw, err := r.googleBackupDenyAccess(ctx, target)
	if err != nil || ctx.Err() != nil {
		return fail()
	}
	tags, err := r.client.readEffectiveTags(ctx, r.common, bucket, location)
	if err != nil {
		return fail()
	}
	return parseBucketGrantBesideOthers(raw.Stdout, target, tags)
}

// effectiveTagsByKey decodes the provider's complete list. A resource has at
// most one value for a key.
func effectiveTagsByKey(raw []byte) (map[string]string, error) {
	var rows []json.RawMessage
	if json.Unmarshal(raw, &rows) != nil || rows == nil || len(rows) > 1000 {
		return nil, errBackupDeny
	}
	tags := map[string]string{}
	for _, row := range rows {
		var tag struct {
			Key   string `json:"tagKey"`
			Value string `json:"tagValue"`
		}
		if json.Unmarshal(row, &tag) != nil || !backupTagID.MatchString(tag.Key) || !strings.HasPrefix(tag.Key, "tagKeys/") || !backupTagID.MatchString(tag.Value) || !strings.HasPrefix(tag.Value, "tagValues/") || tags[tag.Key] != "" {
			return nil, errBackupDeny
		}
		tags[tag.Key] = tag.Value
	}
	return tags, nil
}
