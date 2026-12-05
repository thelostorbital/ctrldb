// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
)

// This proof evaluates only CtrlDB's exact rendered universal deny rules against
// the original policy and regional tag observations. It contains no simulated
// IAM decision and cannot prove a grant, propagation or a successful live probe.
// An applicable deny overrides allow policies; other deny rules cannot cancel it.
// https://docs.cloud.google.com/iam/docs/deny-overview
type backupPolicyBoundDeny struct {
	Source         string
	Policy         BackupDenyObservation
	RuleIndex      int
	ConditionValue bool
}

func proveBackupPolicyDeny(account string, probe backupAccessProbe, r BackupConfigurationRequest, observed backupConfigurationSnapshot, now, until time.Time) (backupPolicyBoundDeny, error) {
	fail := func() (backupPolicyBoundDeny, error) { return backupPolicyBoundDeny{}, errBackupDeny }
	probes, err := backupAccessProbes(account, r)
	if err != nil || probe.Expectation != backupAccessDenied || !slices.Contains(probes, probe) || now.IsZero() || !now.Before(until) || observed.ManifestSHA256 != r.Home.Configuration.Revision() {
		return fail()
	}
	request, bucket, original, uid := r.Home, observed.Home.Bucket, r.HomeBucket, r.HomePolicyUID
	policyObservation := observed.Home.Deny
	if probe.Probe.StepID == BackupDR {
		request, bucket, original, uid = r.DR, observed.DR.Bucket, r.DRBucket, r.DRPolicyUID
		policyObservation = observed.DR.Deny
	}
	policy, err := RenderBackupDenyPolicy(request)
	if err != nil || bucket.Original != original || bucket.ObservedAt.IsZero() || now.Before(bucket.ObservedAt) || policyObservation.ObservedAt != bucket.ObservedAt || until.After(bucket.ObservedAt.Add(observation.MaxEvidenceLifetime)) || policyObservation.Name != policy.Name() || policyObservation.UID != uid || policyObservation.PolicySHA256 != policy.PolicySHA256() || policyObservation.BindingSHA256 != policy.BindingSHA256() || !iamEtagPattern.MatchString(policyObservation.Etag) || policyObservation.CreatedAt.IsZero() || policyObservation.UpdatedAt.Before(policyObservation.CreatedAt) || policyObservation.UpdatedAt.After(now) {
		return fail()
	}
	target, err := backupTarget(request)
	if err != nil {
		return fail()
	}
	tags := policyObservation.Tags
	parent := "//storage.googleapis.com/projects/_/buckets/" + target.bucket
	if tags.KeyID != request.TagKeyID || tags.ValueID != request.TagValueID || tags.Parent != parent || tags.Location != target.location || tags.BindingName != "tagBindings/"+url.PathEscape(parent)+"/"+request.TagValueID || !storageSHA256Pattern.MatchString(tags.SHA256) || !iamEtagPattern.MatchString(tags.KeyEtag) || !iamEtagPattern.MatchString(tags.ValueEtag) {
		return fail()
	}
	var body backupPolicyBody
	if json.Unmarshal(policy.JSON(), &body) != nil || len(body.Rules) != 2 {
		return fail()
	}
	permission := "storage.googleapis.com/" + strings.TrimPrefix(probe.Probe.Permission, "storage.")
	expression := "resource.matchTagId('" + request.TagKeyID + "', '" + request.TagValueID + "')"
	for index, entry := range body.Rules {
		rule := entry.DenyRule
		if slices.Contains(rule.DeniedPermissions, permission) && len(rule.ExceptionPermissions) == 0 && len(rule.DeniedPrincipals) == 1 && rule.DeniedPrincipals[0] == "principalSet://goog/public:all" && !slices.Contains(rule.ExceptionPrincipals, backupDenyWriterPrincipal(probe.Probe.Principal)) && rule.DenialCondition.Expression == expression {
			return backupPolicyBoundDeny{"original-policy-and-regional-tag-v1", policyObservation, index, true}, nil
		}
	}
	return fail()
}
