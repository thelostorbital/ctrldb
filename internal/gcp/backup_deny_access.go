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
	// Unselected asks about a bucket whose own policies do not exist yet, so
	// the explanation holds only other policies.
	Unselected bool `json:"unselected,omitempty"`
}

// explains reports whether the target asks for the full deny explanation.
func (t sdkBackupDenyAccessTarget) explains() bool {
	return t.valid() && (t.OtherPolicyName != "" || t.Unselected)
}

func (t sdkBackupDenyAccessTarget) valid() bool {
	if t.Unselected {
		return t.PolicyName == "" && t.OtherPolicyName == "" && t.sdkIAMContextTarget.valid() && iamUniqueIDPattern.MatchString(t.ProjectNumber) &&
			(t.Probe.StepID == "backup-iam" || t.Probe.StepID == "dr-backup-iam") && t.Probe.Permission == "storage.buckets.setIamPolicy" &&
			t.Probe.ResourceService == "storage.googleapis.com" && t.Probe.ResourceType == "storage.googleapis.com/Bucket"
	}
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
