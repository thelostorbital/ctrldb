// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"slices"
	"strings"
)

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
