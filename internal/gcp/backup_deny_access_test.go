// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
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
func backupDenyProofFixture(t *testing.T) (sdkBackupDenyAccessTarget, BackupDenyRequest, BackupDenyObservation, string, time.Time) {
	t.Helper()
	r, _, _ := backupBucketFixture(t, BackupHome)
	scope, err := backupTarget(r)
	if err != nil {
		t.Fatal(err)
	}
	bucket := "projects/_/buckets/" + scope.bucket
	target := sdkBackupDenyAccessTarget{sdkIAMContextTarget: sdkIAMContextTarget{Account: "operator@example.invalid", Project: r.Configuration.Project(), ProjectNumber: r.ProjectNumber, Probe: IAMProbe{StepID: r.Class, Principal: "operator@example.invalid", Permission: "storage.objects.delete", FullResourceName: "//storage.googleapis.com/" + bucket, ResourceName: bucket + "/objects/staging/probe", ResourceService: "storage.googleapis.com", ResourceType: "storage.googleapis.com/Object"}}}
	policy, err := RenderBackupDenyPolicy(r)
	if err != nil {
		t.Fatal(err)
	}
	target.PolicyName = policy.Name()
	now := time.Date(2026, 9, 18, 0, 1, 0, 0, time.UTC)
	evaluation := iamContextFixture(t, target.sdkIAMContextTarget, "UNKNOWN_INFO", "ALLOW_ACCESS_STATE_UNKNOWN_INFO", "DENY_ACCESS_STATE_UNKNOWN_INFO", "PAB_ACCESS_STATE_ALLOWED")
	raw := backupDenyAccessFixture(t, target, r, "original-policy", evaluation)
	var w backupDenyAccessWire
	if json.Unmarshal([]byte(raw), &w) != nil {
		t.Fatal("wire")
	}
	original, err := policy.Compare(w.Policy, "original-policy", now)
	if err != nil {
		t.Fatal(err)
	}
	parent := "//storage.googleapis.com/" + bucket
	original.Tags = BackupTagObservation{KeyID: r.TagKeyID, ValueID: r.TagValueID, KeyEtag: "key-etag", ValueEtag: "value-etag", BindingName: "tagBindings/" + url.PathEscape(parent) + "/" + r.TagValueID, Parent: parent, Location: scope.location, SHA256: backupHash([]byte("tag fixture"))}
	return target, r, original, raw, now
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
