// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	_ "embed"
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

//go:embed backup_deny_access.py
var sdkBackupDenyAccessProgram string

type sdkBackupDenyAccessTarget struct {
	sdkIAMContextTarget
	PolicyName      string `json:"policyName"`
	OtherPolicyName string `json:"otherPolicyName,omitempty"`
}

func (t sdkBackupDenyAccessTarget) valid() bool {
	prefix := "policies/cloudresourcemanager.googleapis.com%2Fprojects%2F" + t.ProjectNumber + "/denypolicies/"
	if t.OtherPolicyName != "" && (t.Probe.Permission != "storage.objects.delete" || t.Probe.ResourceType != "storage.googleapis.com/Object" || t.OtherPolicyName == t.PolicyName || !strings.HasPrefix(t.OtherPolicyName, prefix) || !backupPolicyID.MatchString(strings.TrimPrefix(t.OtherPolicyName, prefix))) {
		return false
	}
	return t.sdkIAMContextTarget.valid() && iamUniqueIDPattern.MatchString(t.ProjectNumber) && (t.Probe.StepID == BackupHome || t.Probe.StepID == BackupDR) && t.Probe.ResourceService == "storage.googleapis.com" && slices.Contains([]string{"storage.objects.delete", "storage.buckets.delete", "storage.buckets.update", "storage.buckets.setIamPolicy", "storage.buckets.deleteTagBinding"}, t.Probe.Permission) && strings.HasPrefix(t.PolicyName, prefix) && backupPolicyID.MatchString(strings.TrimPrefix(t.PolicyName, prefix))
}

type backupConditionEvaluation struct {
	Value            json.RawMessage   `json:"value,omitempty"`
	Errors           []json.RawMessage `json:"errors,omitempty"`
	EvaluationStates []struct {
		Start  int               `json:"start"`
		End    int               `json:"end"`
		Value  json.RawMessage   `json:"value,omitempty"`
		Errors []json.RawMessage `json:"errors,omitempty"`
	} `json:"evaluationStates"`
}
type backupDenyRuleExplanation struct {
	Deny                 string                    `json:"deny"`
	Permission           string                    `json:"permission"`
	Principal            string                    `json:"principal"`
	ExceptionPermission  string                    `json:"exceptionPermission"`
	ExceptionPrincipal   string                    `json:"exceptionPrincipal"`
	Condition            string                    `json:"condition"`
	ConditionExplanation backupConditionEvaluation `json:"conditionExplanation"`
}
type backupDenyAccessWire struct {
	Evaluation json.RawMessage           `json:"evaluation"`
	Resource   string                    `json:"resource"`
	Policy     json.RawMessage           `json:"policy"`
	PolicyDeny string                    `json:"policyDeny"`
	RuleIndex  int                       `json:"ruleIndex"`
	Rule       backupDenyRuleExplanation `json:"rule"`
}

// A positive proof for one exact rendered backup deny rule. The simulator's
// original decision is retained separately, including an unknown tag result.
// This is not a general CEL evaluator, a grant proof or a live access probe.
// Other deny rules cannot cancel a matching deny rule; no absent allow grant or
// boundary restriction is used as a substitute for this positive policy proof.
// https://docs.cloud.google.com/iam/docs/deny-overview
// https://docs.cloud.google.com/policy-intelligence/docs/troubleshoot-access
// https://docs.cloud.google.com/storage/docs/tags-and-labels
type backupTagBoundDeny struct {
	Source         string
	Policy         BackupDenyObservation
	RuleIndex      int
	ConditionValue bool
	ProviderRule   backupDenyRuleExplanation
}

func backupDenyPositiveOrUnresolved(state string) bool {
	return state == "DENY_ACCESS_STATE_DENIED" || state == "DENY_ACCESS_STATE_UNKNOWN_INFO" || state == "DENY_ACCESS_STATE_UNKNOWN_CONDITIONAL"
}
func backupConditionNotContradicted(c backupConditionEvaluation, expression string) bool {
	positiveOrMissing := func(v json.RawMessage) bool { return len(v) == 0 || string(v) == "true" }
	if !positiveOrMissing(c.Value) || len(c.Errors) != 0 || len(c.EvaluationStates) != 1 {
		return false
	}
	v := c.EvaluationStates[0]
	return v.Start == 0 && v.End == len(expression) && positiveOrMissing(v.Value) && len(v.Errors) == 0
}

func parseBackupTagBoundDeny(raw []byte, target sdkBackupDenyAccessTarget, r BackupDenyRequest, original BackupDenyObservation, now time.Time) (backupAccessDecision, backupTagBoundDeny, error) {
	fail := func() (backupAccessDecision, backupTagBoundDeny, error) {
		return backupAccessDecision{}, backupTagBoundDeny{}, errBackupDeny
	}
	var w backupDenyAccessWire
	if !target.valid() || target.OtherPolicyName != "" || target.Project != r.Configuration.Project() || target.ProjectNumber != r.ProjectNumber || target.Probe.StepID != r.Class || len(raw) > 128<<10 || decodeProviderJSON(raw, &w, false) != nil {
		return fail()
	}
	// Validate projection keys separately; the complete policy and IAM tuple have
	// their own stricter parsers, including duplicate and case-variant rejection.
	var envelope map[string]json.RawMessage
	if json.Unmarshal(raw, &envelope) != nil || len(envelope) != 6 {
		return fail()
	}
	for k := range envelope {
		if !slices.Contains([]string{"evaluation", "resource", "policy", "policyDeny", "ruleIndex", "rule"}, k) {
			return fail()
		}
	}
	if strings.TrimSpace(string(envelope["ruleIndex"])) != strconv.Itoa(w.RuleIndex) {
		return fail()
	}
	if !backupAuditExactJSON(envelope["rule"], "deny permission principal exceptionPermission exceptionPrincipal condition conditionExplanation value errors evaluationStates start end") {
		return fail()
	}
	evaluation, err := parseIAMContextWire(w.Evaluation, target.sdkIAMContextTarget)
	if err != nil {
		return fail()
	}
	d := evaluation.Decision
	// An applicable deny rule overrides every allow policy. Unknown group
	// membership in an allow binding cannot cancel this independently proved
	// denial. parseIAMContextWire still validates all enum values and the full
	// tuple; retain the unresolved allow state rather than relabeling it.
	if (d.Boundary != "PAB_ACCESS_STATE_ALLOWED" && d.Boundary != "PAB_ACCESS_STATE_NOT_ALLOWED" && d.Boundary != "PAB_ACCESS_STATE_NOT_ENFORCED") || !backupDenyPositiveOrUnresolved(d.Deny) || !backupDenyPositiveOrUnresolved(w.PolicyDeny) || !backupDenyPositiveOrUnresolved(w.Rule.Deny) {
		return fail()
	}
	policy, err := RenderBackupDenyPolicy(r)
	if err != nil || target.PolicyName != policy.Name() || w.Resource != "//cloudresourcemanager.googleapis.com/projects/"+r.ProjectNumber {
		return fail()
	}
	observed, err := policy.Compare(w.Policy, original.UID, now)
	if err != nil || original.ObservedAt.IsZero() || now.Before(original.ObservedAt) {
		return fail()
	}
	observed.ObservedAt, observed.Tags = original.ObservedAt, original.Tags
	if observed != original {
		return fail()
	}
	scope, err := backupTarget(r)
	if err != nil {
		return fail()
	}
	bucket := "projects/_/buckets/" + scope.bucket
	tag := original.Tags
	if tag.KeyID != r.TagKeyID || tag.ValueID != r.TagValueID || tag.Parent != "//storage.googleapis.com/"+bucket || tag.Location != scope.location || tag.BindingName != "tagBindings/"+url.PathEscape(tag.Parent)+"/"+r.TagValueID || !storageSHA256Pattern.MatchString(tag.SHA256) || !iamEtagPattern.MatchString(tag.KeyEtag) || !iamEtagPattern.MatchString(tag.ValueEtag) {
		return fail()
	}
	if target.Probe.FullResourceName != "//storage.googleapis.com/"+bucket {
		return fail()
	}
	if target.Probe.Permission == "storage.objects.delete" {
		if target.Probe.Principal == r.Writer.Email || target.Probe.ResourceType != "storage.googleapis.com/Object" || !strings.HasPrefix(target.Probe.ResourceName, bucket+"/objects/") {
			return fail()
		}
	} else if target.Probe.ResourceType != "storage.googleapis.com/Bucket" || target.Probe.ResourceName != bucket {
		return fail()
	}
	var body backupPolicyBody
	if json.Unmarshal(w.Policy, &body) != nil || len(body.Rules) != 2 || w.RuleIndex < 0 || w.RuleIndex >= len(body.Rules) {
		return fail()
	}
	rule := body.Rules[w.RuleIndex].DenyRule
	permission := "storage.googleapis.com/" + strings.TrimPrefix(target.Probe.Permission, "storage.")
	expression := "resource.matchTagId('" + r.TagKeyID + "', '" + r.TagValueID + "')"
	if !slices.Contains(rule.DeniedPermissions, permission) || len(rule.ExceptionPermissions) != 0 || len(rule.DeniedPrincipals) != 1 || rule.DeniedPrincipals[0] != "principalSet://goog/public:all" || slices.Contains(rule.ExceptionPrincipals, backupDenyWriterPrincipal(target.Probe.Principal)) || rule.DenialCondition.Expression != expression {
		return fail()
	}
	x := w.Rule
	if x.Permission != "PERMISSION_PATTERN_MATCHED" || x.Principal != "MEMBERSHIP_MATCHED" || x.ExceptionPermission != "PERMISSION_PATTERN_NOT_MATCHED" || x.ExceptionPrincipal != "MEMBERSHIP_NOT_MATCHED" || x.Condition != expression || !backupConditionNotContradicted(x.ConditionExplanation, expression) {
		return fail()
	}
	// Preserve raw provider states. Only this independent, fully bound proof
	// establishes the expected denial; generic unknown IAM decisions still fail.
	decision := backupAccessDecision{d.Overall, d.Allow, d.Deny, d.Boundary, evaluation}
	proof := backupTagBoundDeny{Source: "recorded-policy-and-regional-tag-v1", Policy: original, RuleIndex: w.RuleIndex, ConditionValue: true, ProviderRule: x}
	return decision, proof, nil
}

func (reader backupAccessReader) readBackupTagBoundDeny(ctx context.Context, probe backupAccessProbe, r BackupDenyRequest, original BackupDenyObservation) (backupAccessDecision, backupTagBoundDeny, error) {
	fail := func() (backupAccessDecision, backupTagBoundDeny, error) {
		return backupAccessDecision{}, backupTagBoundDeny{}, errBackupDeny
	}
	if reader.client == nil || ctx == nil || ctx.Err() != nil || probe.Expectation != backupAccessDenied {
		return fail()
	}
	policy, err := RenderBackupDenyPolicy(r)
	if err != nil {
		return fail()
	}
	target := sdkBackupDenyAccessTarget{sdkIAMContextTarget: sdkIAMContextTarget{Account: reader.common.account, Project: reader.common.project, ProjectNumber: reader.common.projectNumber, Probe: probe.Probe}, PolicyName: policy.Name()}
	raw, err := reader.client.boundary.runSDKBackupDenyAccess(ctx, reader.request, reader.runtime, target)
	if err != nil || raw.Stderr.String() != "" || ctx.Err() != nil {
		return fail()
	}
	return parseBackupTagBoundDeny(raw.Stdout, target, r, original, reader.client.clock().UTC())
}
