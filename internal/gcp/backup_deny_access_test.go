// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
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
func TestBackupTagBoundDenyRequiresCompletePositiveProof(t *testing.T) {
	target, r, original, raw, now := backupDenyProofFixture(t)
	d, p, err := parseBackupTagBoundDeny([]byte(raw), target, r, original, now)
	if err != nil || d.Deny != "DENY_ACCESS_STATE_UNKNOWN_INFO" || d.Allow != "ALLOW_ACCESS_STATE_UNKNOWN_INFO" || !p.ConditionValue || p.Policy != original || p.Source != "recorded-policy-and-regional-tag-v1" {
		t.Fatal("missing independently bound proof", err)
	}
	// The generic matrix still refuses this unknown result, even though the
	// backup-only path can establish a separate positive deny rule proof.
	if backupAccessMatches(d.Evaluation.Decision, backupAccessDenied) {
		t.Fatal("generic unknown accepted")
	}
	for _, fault := range []string{"missing policy", "replacement", "etag", "policy body", "resource", "wrong tuple", "allow invalid", "boundary unknown", "provider allows", "rule allows", "permission unknown", "principal unknown", "exception matches", "condition false", "condition unknown errors", "condition extent", "condition state false", "condition state errors", "different condition", "wrong index", "null index", "missing index", "case alias", "extra field", "duplicate", "trailing", "tag missing", "tag wrong", "tag location", "tag binding", "time regression", "writer exception"} {
		t.Run(fault, func(t *testing.T) {
			var w map[string]any
			if json.Unmarshal([]byte(raw), &w) != nil {
				t.Fatal("fixture")
			}
			expected := original
			input := target
			at := now
			rule := w["rule"].(map[string]any)
			policy := w["policy"].(map[string]any)
			eval := w["evaluation"].(map[string]any)
			decision := eval["decision"].(map[string]any)
			switch fault {
			case "missing policy":
				delete(w, "policy")
			case "replacement":
				policy["uid"] = "replacement"
			case "etag":
				policy["etag"] = "different-etag"
			case "policy body":
				policy["displayName"] = "foreign"
			case "resource":
				w["resource"] = "//cloudresourcemanager.googleapis.com/projects/987654321"
			case "wrong tuple":
				decision["accessTuple"].(map[string]any)["principal"] = "foreign@example.invalid"
			case "allow invalid":
				decision["allow"] = "ALLOW_ACCESS_STATE_UNRECOGNIZED"
			case "boundary unknown":
				decision["boundary"] = "PAB_ACCESS_STATE_UNKNOWN_INFO"
			case "provider allows":
				decision["overall"] = "CAN_ACCESS"
				decision["deny"] = "DENY_ACCESS_STATE_NOT_DENIED"
			case "rule allows":
				rule["deny"] = "DENY_ACCESS_STATE_NOT_DENIED"
			case "permission unknown":
				rule["permission"] = "PERMISSION_PATTERN_UNKNOWN_INFO"
			case "principal unknown":
				rule["principal"] = "MEMBERSHIP_UNKNOWN_INFO"
			case "exception matches":
				rule["exceptionPrincipal"] = "MEMBERSHIP_MATCHED"
			case "condition false":
				rule["conditionExplanation"].(map[string]any)["value"] = false
			case "condition unknown errors":
				rule["conditionExplanation"].(map[string]any)["errors"] = []any{map[string]any{"code": 7}}
			case "condition extent":
				rule["conditionExplanation"].(map[string]any)["evaluationStates"].([]any)[0].(map[string]any)["end"] = len(rule["condition"].(string)) - 1
			case "condition state false":
				rule["conditionExplanation"].(map[string]any)["evaluationStates"].([]any)[0].(map[string]any)["value"] = false
			case "condition state errors":
				rule["conditionExplanation"].(map[string]any)["evaluationStates"].([]any)[0].(map[string]any)["errors"] = []any{map[string]any{"code": 7}}
			case "different condition":
				rule["condition"] = "true"
			case "wrong index":
				w["ruleIndex"] = 8
			case "null index":
				w["ruleIndex"] = nil
			case "missing index":
				delete(w, "ruleIndex")
			case "case alias":
				rule["Permission"] = rule["permission"]
				delete(rule, "permission")
			case "extra field":
				rule["unexpected"] = true
			case "tag missing":
				expected.Tags = BackupTagObservation{}
			case "tag wrong":
				expected.Tags.ValueID = "tagValues/999"
			case "tag location":
				expected.Tags.Location = "foreign-region"
			case "tag binding":
				expected.Tags.BindingName = "foreign"
			case "time regression":
				at = now.Add(-time.Second)
			case "writer exception":
				input.Probe.Principal = r.Writer.Email
				decision["accessTuple"].(map[string]any)["principal"] = r.Writer.Email
			}
			bad := backupBucketJSON(t, w)
			if fault == "duplicate" {
				bad = append([]byte(`{"ruleIndex":0,`), bad[1:]...)
			}
			if fault == "trailing" {
				bad = append(bad, []byte(`{}`)...)
			}
			got, proof, err := parseBackupTagBoundDeny(bad, input, r, expected, at)
			if err == nil || got != (backupAccessDecision{}) || proof.Source != "" {
				t.Fatal("unsafe or partial proof", fault, err)
			}
		})
	}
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

func TestBackupTagBoundDenyReaderRefusesTransportFailures(t *testing.T) {
	target, r, original, raw, now := backupDenyProofFixture(t)
	for _, fault := range []string{"none", "warning", "failure", "canceled", "replacement", "output limit"} {
		t.Run(fault, func(t *testing.T) {
			quoted := "'" + strings.ReplaceAll(raw, "'", "'\"'\"'") + "'"
			script := "printf '%s' " + quoted + "\n"
			if fault == "warning" {
				script += "printf 'SYNTHETIC_SECRET' >&2\n"
			}
			if fault == "failure" {
				script += "exit 1\n"
			}
			c, runtime, request := pricingBridgeFixture(t, script)
			if fault != "output limit" {
				request.StdoutLimitBytes = 128 << 10
			}
			c.clock = func() time.Time { return now }
			if fault == "replacement" {
				if err := os.WriteFile(runtime.python+"-replacement", []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(runtime.python+"-replacement", runtime.python); err != nil {
					t.Fatal(err)
				}
			}
			reader := backupAccessReader{client: c, common: commandContext{account: target.Account, project: target.Project, projectNumber: target.ProjectNumber}, runtime: runtime, request: request}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			d, p, err := reader.readBackupTagBoundDeny(ctx, backupAccessProbe{target.Probe, backupAccessDenied}, r, original)
			if (err == nil) != (fault == "none") {
				t.Fatal(fault, err)
			}
			if err != nil && (d != (backupAccessDecision{}) || p.Source != "" || strings.Contains(err.Error(), "SYNTHETIC_SECRET")) {
				t.Fatal("partial or private response escaped")
			}
		})
	}
}
