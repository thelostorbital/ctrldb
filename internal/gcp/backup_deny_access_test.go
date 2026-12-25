// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func backupDenyAccessFixture(t *testing.T, target sdkBackupDenyAccessTarget, request BackupDenyRequest, uid, evaluation string) string {
	t.Helper()
	policy, err := RenderBackupDenyPolicy(request)
	if err != nil {
		t.Fatal(err)
	}
	body := backupPolicyResponse(t, policy)
	body["uid"] = uid
	raw := backupBucketJSON(t, body)
	var wire struct{ Rules []backupPolicyRule }
	if json.Unmarshal(raw, &wire) != nil {
		t.Fatal("policy fixture")
	}
	index := -1
	for i, rule := range wire.Rules {
		if slices.Contains(rule.DenyRule.DeniedPermissions, "storage.googleapis.com/"+strings.TrimPrefix(target.Probe.Permission, "storage.")) {
			index = i
		}
	}
	if index < 0 {
		t.Fatal("missing rule")
	}
	expression := wire.Rules[index].DenyRule.DenialCondition.Expression
	var d diskLabelIAMWire
	if json.Unmarshal([]byte(evaluation), &d) != nil {
		t.Fatal("evaluation fixture")
	}
	output := map[string]any{"evaluation": json.RawMessage(evaluation), "resource": "//cloudresourcemanager.googleapis.com/projects/" + request.ProjectNumber, "policy": body, "policyDeny": d.Decision.Deny, "ruleIndex": index, "rule": map[string]any{
		"deny": d.Decision.Deny, "permission": "PERMISSION_PATTERN_MATCHED", "principal": "MEMBERSHIP_MATCHED", "exceptionPermission": "PERMISSION_PATTERN_NOT_MATCHED", "exceptionPrincipal": "MEMBERSHIP_NOT_MATCHED", "condition": expression, "conditionExplanation": map[string]any{"evaluationStates": []any{map[string]any{"end": len(expression)}}}}}
	return string(backupBucketJSON(t, output))
}

func installBackupDenyAccessSDK(t *testing.T, python string, requests BackupConfigurationRequest, rows []backupAccessSDKFixture) {
	t.Helper()
	data, err := os.ReadFile(python)
	if err != nil {
		t.Fatal(err)
	}
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
	cases := ""
	for _, row := range rows {
		r, uid := requests.Home, requests.HomePolicyUID
		if row.Target.Probe.StepID == BackupDR {
			r, uid = requests.DR, requests.DRPolicyUID
		}
		if !slices.Contains([]string{"storage.buckets.delete", "storage.buckets.update", "storage.buckets.setIamPolicy", "storage.buckets.deleteTagBinding", "storage.objects.delete"}, row.Target.Probe.Permission) || (row.Target.Probe.Permission == "storage.objects.delete" && row.Target.Probe.Principal == r.Writer.Email) {
			continue
		}
		policy, err := RenderBackupDenyPolicy(r)
		if err != nil {
			t.Fatal(err)
		}
		target := sdkBackupDenyAccessTarget{sdkIAMContextTarget: row.Target, PolicyName: policy.Name()}
		raw, err := json.Marshal(target)
		if err != nil {
			t.Fatal(err)
		}
		response := backupDenyAccessFixture(t, target, r, uid, row.Response)
		cases += quote(string(raw)) + ") printf '%s' " + quote(response) + ";;\n"
	}
	script := strings.Replace(string(data), "*) exit 9;;", cases+"*) exit 9;;", 1)
	if err := os.WriteFile(python, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
}

// Seed the new transport with the same policy metadata the configuration
// observer actually reads, including the original UID, timestamps and etag.
func seedBackupDenySDKRow(t *testing.T, state *storageFactorySDKState, requests BackupConfigurationRequest, target sdkIAMContextTarget, evaluation string) {
	t.Helper()
	r, uid := requests.Home, requests.HomePolicyUID
	if target.Probe.StepID == BackupDR {
		r, uid = requests.DR, requests.DRPolicyUID
	}
	policy, err := RenderBackupDenyPolicy(r)
	if err != nil {
		t.Fatal(err)
	}
	query := sdkBackupDenyAccessTarget{sdkIAMContextTarget: target, PolicyName: policy.Name()}
	response := backupDenyAccessFixture(t, query, r, uid, evaluation)
	actual, err := os.ReadFile(filepath.Join(state.SDK, "responses", "iam_policies_get_"+r.PolicyID))
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]json.RawMessage
	if json.Unmarshal([]byte(response), &wire) != nil {
		t.Fatal("deny response fixture")
	}
	wire["policy"] = actual
	key, err := json.Marshal(query)
	if err != nil {
		t.Fatal(err)
	}
	value, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	state.GrowthIAM[backupHash(key)] = value
}
