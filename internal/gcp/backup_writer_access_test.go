// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func backupWriterFixture(t *testing.T, class string) (sdkBackupDenyAccessTarget, BackupConfigurationRequest, backupConfigurationSnapshot, []byte, time.Time) {
	t.Helper()
	home, hb, _ := backupBucketFixture(t, BackupHome)
	dr, db, _ := backupBucketFixture(t, BackupDR)
	home.ProjectNumber, dr.ProjectNumber = "123456789", "123456789"
	dr.PolicyID, dr.Writer.UniqueID = "ctrldb-example-dr", "223456789012345678901"
	r := BackupConfigurationRequest{Home: home, DR: dr, HomeBucket: hb, DRBucket: db, HomePolicyUID: "synthetic-home-policy", DRPolicyUID: "synthetic-dr-policy"}
	now := time.Date(2026, 9, 18, 0, 1, 0, 0, time.UTC)
	configuration := backupConfigurationSnapshot{ManifestSHA256: home.Configuration.Revision()}
	bodies := map[string]any{}
	names := map[string]string{}
	for _, request := range []BackupDenyRequest{home, dr} {
		policy, err := RenderBackupDenyPolicy(request)
		if err != nil {
			t.Fatal(err)
		}
		uid := r.HomePolicyUID
		if request.Class == BackupDR {
			uid = r.DRPolicyUID
		}
		body := backupPolicyResponse(t, policy)
		body["uid"] = uid
		original, err := policy.Compare(backupBucketJSON(t, body), uid, now)
		if err != nil {
			t.Fatal(err)
		}
		scope, err := backupTarget(request)
		if err != nil {
			t.Fatal(err)
		}
		parent := "//storage.googleapis.com/projects/_/buckets/" + scope.bucket
		original.Tags = BackupTagObservation{KeyID: request.TagKeyID, ValueID: request.TagValueID, KeyEtag: "key-etag", ValueEtag: "value-etag", BindingName: "tagBindings/" + url.PathEscape(parent) + "/" + request.TagValueID, Parent: parent, Location: scope.location, SHA256: backupHash([]byte("synthetic tag evidence"))}
		if request.Class == BackupHome {
			configuration.Home.Deny = original
		} else {
			configuration.DR.Deny = original
		}
		bodies[request.Class], names[request.Class] = body, policy.Name()
	}
	probes, err := backupAccessProbes("operator@example.invalid", r)
	if err != nil {
		t.Fatal(err)
	}
	var probe IAMProbe
	for _, p := range probes {
		if p.Expectation == backupAccessGranted && p.Probe.Permission == "storage.objects.delete" && p.Probe.StepID == class {
			probe = p.Probe
		}
	}
	other := dr
	if class == BackupDR {
		other = home
	}
	target := sdkBackupDenyAccessTarget{sdkIAMContextTarget: sdkIAMContextTarget{Account: "operator@example.invalid", Project: r.Home.Configuration.Project(), ProjectNumber: r.Home.ProjectNumber, Probe: probe}, PolicyName: names[class], OtherPolicyName: names[other.Class]}
	rule := func(deny, permission, exception string) map[string]any {
		return map[string]any{"deny": deny, "permission": permission, "principal": "MEMBERSHIP_MATCHED", "exceptionPermission": "PERMISSION_PATTERN_NOT_MATCHED", "exceptionPrincipal": exception, "condition": "", "conditionExplanation": map[string]any{}}
	}
	bucketRule := rule("DENY_ACCESS_STATE_NOT_DENIED", "PERMISSION_PATTERN_NOT_MATCHED", "MEMBERSHIP_NOT_MATCHED")
	ownRule := rule("DENY_ACCESS_STATE_NOT_DENIED", "PERMISSION_PATTERN_MATCHED", "MEMBERSHIP_MATCHED")
	crossRule := rule("DENY_ACCESS_STATE_UNKNOWN_INFO", "PERMISSION_PATTERN_MATCHED", "MEMBERSHIP_NOT_MATCHED")
	expression := "resource.matchTagId('" + other.TagKeyID + "', '" + other.TagValueID + "')"
	crossRule["condition"] = expression
	crossRule["conditionExplanation"] = map[string]any{"evaluationStates": []any{map[string]any{"end": len(expression)}}}
	raw := backupBucketJSON(t, map[string]any{
		"evaluation":         json.RawMessage(iamContextFixture(t, target.sdkIAMContextTarget, "UNKNOWN_INFO", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_UNKNOWN_INFO", "PAB_ACCESS_STATE_NOT_ENFORCED")),
		"permissionDeniable": true,
		"resources": []any{map[string]any{"resource": "//cloudresourcemanager.googleapis.com/projects/" + r.Home.ProjectNumber, "deny": "DENY_ACCESS_STATE_UNKNOWN_INFO", "policies": []any{
			map[string]any{"name": names[class], "deny": "DENY_ACCESS_STATE_NOT_DENIED", "policy": bodies[class], "rules": []any{bucketRule, ownRule}},
			map[string]any{"name": names[other.Class], "deny": "DENY_ACCESS_STATE_UNKNOWN_INFO", "policy": bodies[other.Class], "rules": []any{bucketRule, crossRule}},
		}}},
	})
	return target, r, configuration, raw, now
}

func TestBackupWriterNoDenyRequiresCompleteBoundOppositeTagProof(t *testing.T) {
	for _, class := range []string{BackupHome, BackupDR} {
		t.Run(class, func(t *testing.T) {
			target, r, configuration, raw, now := backupWriterFixture(t, class)
			d, p, err := parseBackupWriterNoDeny(raw, target, r, configuration, now, nil)
			if err != nil || p == nil || p.Source != "original-cross-class-policy-and-regional-tag-v1" || p.OtherConditionValue || d.Deny != "DENY_ACCESS_STATE_UNKNOWN_INFO" || backupAccessMatches(d.Evaluation.Decision, backupAccessGranted) {
				t.Fatal("separate bound proof missing or raw unknown relabeled", err)
			}
		})
	}
}

func TestBackupWriterNoDenyRejectsIncompleteContradictoryOrChangedEvidence(t *testing.T) {
	faults := []string{"allow unknown", "allow missing", "boundary unknown", "boundary denied", "overall denied", "overall granted", "deny explicit", "permission not deniable", "missing resources", "hidden resource", "unknown ancestor", "hidden policy", "unknown foreign policy", "missing own policy", "missing cross policy", "duplicate policy", "duplicate resource", "foreign project", "resource says no deny", "policy says no deny", "own policy unknown", "own rule denied", "own exception unknown", "own exception absent", "own permission unknown", "bucket rule unknown", "bucket permission matches", "irrelevant invalid enum", "principal unknown", "exception matches", "permission unknown", "exception permission unknown", "condition changed", "condition true", "condition null", "condition false", "condition error", "condition extent", "condition state true", "rule missing", "cross UID", "own UID", "cross etag", "policy changed", "tag missing", "tag wrong key", "tag wrong value", "tag binding", "tag etag", "different configured key", "same configured value", "wrong writer", "wrong prefix", "target other policy", "wrong original UID", "manifest mismatch", "time regression", "missing field", "case alias", "extra field", "duplicate JSON", "trailing JSON", "oversize"}
	for _, fault := range faults {
		t.Run(fault, func(t *testing.T) {
			target, r, configuration, raw, now := backupWriterFixture(t, BackupHome)
			var w map[string]any
			if json.Unmarshal(raw, &w) != nil {
				t.Fatal("fixture")
			}
			resources := w["resources"].([]any)
			resource := resources[0].(map[string]any)
			policies := resource["policies"].([]any)
			own := policies[0].(map[string]any)
			cross := policies[1].(map[string]any)
			crossRules := cross["rules"].([]any)
			rule := crossRules[1].(map[string]any)
			condition := rule["conditionExplanation"].(map[string]any)
			decision := w["evaluation"].(map[string]any)["decision"].(map[string]any)
			switch fault {
			case "allow unknown":
				decision["allow"] = "ALLOW_ACCESS_STATE_UNKNOWN_INFO"
			case "allow missing":
				decision["allow"] = "ALLOW_ACCESS_STATE_NOT_GRANTED"
			case "boundary unknown":
				decision["boundary"] = "PAB_ACCESS_STATE_UNKNOWN_INFO"
			case "boundary denied":
				decision["boundary"] = "PAB_ACCESS_STATE_NOT_ALLOWED"
			case "overall denied":
				decision["overall"] = "CANNOT_ACCESS"
			case "overall granted":
				decision["overall"] = "CAN_ACCESS"
			case "deny explicit":
				decision["deny"] = "DENY_ACCESS_STATE_DENIED"
			case "permission not deniable":
				w["permissionDeniable"] = false
			case "missing resources":
				w["resources"] = []any{}
			case "hidden resource":
				resource["resource"] = ""
			case "unknown ancestor":
				w["resources"] = append(resources, map[string]any{"resource": "//cloudresourcemanager.googleapis.com/organizations/987654321", "deny": "DENY_ACCESS_STATE_UNKNOWN_INFO", "policies": []any{}})
			case "hidden policy":
				cross["name"] = ""
				cross["policy"] = nil
			case "unknown foreign policy":
				resource["policies"] = append(policies, map[string]any{"name": "policies/cloudresourcemanager.googleapis.com%2Fprojects%2F123456789/denypolicies/unrelated", "deny": "DENY_ACCESS_STATE_UNKNOWN_INFO", "policy": nil, "rules": []any{}})
			case "missing own policy":
				resource["policies"] = policies[1:]
			case "missing cross policy":
				resource["policies"] = policies[:1]
			case "duplicate policy":
				resource["policies"] = append(policies, policies[1])
			case "duplicate resource":
				w["resources"] = append(resources, resources[0])
			case "foreign project":
				resource["resource"] = "//cloudresourcemanager.googleapis.com/projects/987654321"
			case "resource says no deny":
				resource["deny"] = "DENY_ACCESS_STATE_NOT_DENIED"
			case "policy says no deny":
				cross["deny"] = "DENY_ACCESS_STATE_NOT_DENIED"
			case "own policy unknown":
				own["deny"] = "DENY_ACCESS_STATE_UNKNOWN_INFO"
			case "own exception unknown":
				own["rules"].([]any)[1].(map[string]any)["exceptionPrincipal"] = "MEMBERSHIP_UNKNOWN_INFO"
			case "own exception absent":
				own["rules"].([]any)[1].(map[string]any)["exceptionPrincipal"] = "MEMBERSHIP_NOT_MATCHED"
			case "own permission unknown":
				own["rules"].([]any)[1].(map[string]any)["permission"] = "PERMISSION_PATTERN_MATCHING_STATE_UNSPECIFIED"
			case "own rule denied":
				own["rules"].([]any)[1].(map[string]any)["deny"] = "DENY_ACCESS_STATE_DENIED"
			case "irrelevant invalid enum":
				crossRules[0].(map[string]any)["principal"] = "INVALID_PROVIDER_ENUM"
			case "bucket rule unknown":
				crossRules[0].(map[string]any)["deny"] = "DENY_ACCESS_STATE_UNKNOWN_INFO"
			case "bucket permission matches":
				crossRules[0].(map[string]any)["permission"] = "PERMISSION_PATTERN_MATCHED"
			case "principal unknown":
				rule["principal"] = "MEMBERSHIP_UNKNOWN_INFO"
			case "exception matches":
				rule["exceptionPrincipal"] = "MEMBERSHIP_MATCHED"
			case "permission unknown":
				rule["permission"] = "PERMISSION_PATTERN_MATCHING_STATE_UNSPECIFIED"
			case "exception permission unknown":
				rule["exceptionPermission"] = "PERMISSION_PATTERN_MATCHING_STATE_UNSPECIFIED"
			case "condition changed":
				rule["condition"] = "false"
			case "condition true":
				condition["value"] = true
			case "condition null":
				condition["value"] = nil
			case "condition false":
				condition["value"] = false
			case "condition error":
				condition["errors"] = []any{map[string]any{"code": 7}}
			case "condition extent":
				condition["evaluationStates"].([]any)[0].(map[string]any)["end"] = 1
			case "condition state true":
				condition["evaluationStates"].([]any)[0].(map[string]any)["value"] = true
			case "rule missing":
				cross["rules"] = crossRules[:1]
			case "cross UID":
				cross["policy"].(map[string]any)["uid"] = "replacement"
			case "own UID":
				own["policy"].(map[string]any)["uid"] = "replacement"
			case "cross etag":
				cross["policy"].(map[string]any)["etag"] = "replacement-etag"
			case "policy changed":
				cross["policy"].(map[string]any)["rules"].([]any)[1].(map[string]any)["denyRule"].(map[string]any)["exceptionPrincipals"] = []any{}
			case "tag missing":
				configuration.Home.Deny.Tags = BackupTagObservation{}
			case "tag wrong key":
				configuration.Home.Deny.Tags.KeyID = r.DR.TagKeyID + "1"
			case "tag wrong value":
				configuration.Home.Deny.Tags.ValueID = r.DR.TagValueID
			case "tag binding":
				configuration.Home.Deny.Tags.BindingName = configuration.DR.Deny.Tags.BindingName
			case "tag etag":
				configuration.Home.Deny.Tags.KeyEtag = ""
			case "different configured key":
				r.DR.TagKeyID = r.Home.TagKeyID + "1"
			case "same configured value":
				r.DR.TagValueID = r.Home.TagValueID
			case "wrong writer":
				target.Probe.Principal = r.DR.Writer.Email
			case "wrong prefix":
				target.Probe.ResourceName += "-foreign"
			case "target other policy":
				target.OtherPolicyName = target.PolicyName
			case "wrong original UID":
				configuration.DR.Deny.UID = "replacement"
			case "manifest mismatch":
				configuration.ManifestSHA256 = strings.Repeat("f", 64)
			case "time regression":
				now = now.Add(-time.Second)
			case "missing field":
				delete(cross, "rules")
			case "case alias":
				w["Resources"] = w["resources"]
				delete(w, "resources")
			case "extra field":
				cross["ignored"] = true
			}
			raw = backupBucketJSON(t, w)
			switch fault {
			case "duplicate JSON":
				raw = []byte(strings.Replace(string(raw), `"permissionDeniable":true`, `"permissionDeniable":true,"permissionDeniable":true`, 1))
			case "trailing JSON":
				raw = append(raw, []byte(" {}")...)
			case "oversize":
				raw = append(raw, []byte(strings.Repeat(" ", 128<<10))...)
			}
			d, p, err := parseBackupWriterNoDeny(raw, target, r, configuration, now, nil)
			if err == nil || p != nil || d != (backupAccessDecision{}) {
				t.Fatal("incomplete writer proof accepted", fault)
			}
		})
	}
}

func TestBackupWriterNoDenyRetainsKnownUnrelatedPolicies(t *testing.T) {
	target, r, configuration, raw, now := backupWriterFixture(t, BackupHome)
	var w map[string]any
	_ = json.Unmarshal(raw, &w)
	resources := w["resources"].([]any)
	w["resources"] = append(resources, map[string]any{"resource": "//cloudresourcemanager.googleapis.com/organizations/987654321", "deny": "DENY_ACCESS_STATE_NOT_DENIED", "policies": []any{
		map[string]any{"name": "policies/cloudresourcemanager.googleapis.com%2Forganizations%2F987654321/denypolicies/unrelated", "deny": "DENY_ACCESS_STATE_NOT_DENIED", "policy": nil, "rules": []any{}},
	}})
	_, proof, err := parseBackupWriterNoDeny(backupBucketJSON(t, w), target, r, configuration, now, nil)
	if err != nil || proof == nil || len(proof.Explanation.Resources) != 2 {
		t.Fatal("known ancestor decision lost", err)
	}
}

func installBackupWriterAccessSDK(t *testing.T, sdk, python string, rows []backupAccessSDKFixture, fault string) {
	t.Helper()
	data, err := os.ReadFile(python)
	if err != nil {
		t.Fatal(err)
	}
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
	cases := ""
	// The same explanations answer the official Troubleshooter client.
	explanations := map[IAMProbe]writerExplanation{}
	for _, class := range []string{BackupHome, BackupDR} {
		target, _, _, raw, _ := backupWriterFixture(t, class)
		found := false
		for _, row := range rows {
			if row.Target == target.sdkIAMContextTarget {
				found = true
			}
		}
		if !found {
			t.Fatal("writer SDK fixture is not a derived matrix tuple")
		}
		if fault == "writer hidden deny" {
			var wire map[string]any
			if json.Unmarshal(raw, &wire) != nil {
				t.Fatal("writer fixture")
			}
			wire["resources"] = append(wire["resources"].([]any), map[string]any{"resource": "", "deny": "DENY_ACCESS_STATE_UNKNOWN_INFO", "policies": []any{}})
			raw = backupBucketJSON(t, wire)
		}
		query, err := json.Marshal(target)
		if err != nil {
			t.Fatal(err)
		}
		action := "printf '%s' " + quote(string(raw))
		if fault == "writer SDK warning" {
			action += "; printf '%s' 'SYNTHETIC_PRIVATE_ERROR' >&2"
		}
		if fault == "writer SDK unavailable" {
			action = "exit 23"
		}
		explanations[target.Probe] = writerExplanation{status: 200, body: googleBackupDenyProvider(t, raw)}
		if fault == "writer SDK unavailable" {
			explanations[target.Probe] = writerExplanation{status: 503}
		}
		cases += quote(string(query)) + ") " + action + ";;\n"
	}
	registerWriterExplanations(t, sdk, explanations)
	script := strings.Replace(string(data), "*) exit 9;;", cases+"*) exit 9;;", 1)
	if err := os.WriteFile(python, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
}

func TestBackupWriterNoDenyCanProveOriginalMatchedWriterException(t *testing.T) {
	target, r, configuration, raw, now := backupWriterFixture(t, BackupHome)
	var w map[string]any
	_ = json.Unmarshal(raw, &w)
	own := w["resources"].([]any)[0].(map[string]any)["policies"].([]any)[0].(map[string]any)
	own["deny"] = "DENY_ACCESS_STATE_UNKNOWN_INFO"
	own["rules"].([]any)[1].(map[string]any)["deny"] = "DENY_ACCESS_STATE_UNKNOWN_INFO"
	_, proof, err := parseBackupWriterNoDeny(backupBucketJSON(t, w), target, r, configuration, now, nil)
	if err != nil || proof == nil || !proof.OwnWriterExceptionMatched || proof.OtherConditionValue {
		t.Fatal("original matched exception proof missing", err)
	}
}

func TestBackupWriterNoDenyRejectsContradictoryOtherRuleCondition(t *testing.T) {
	for _, location := range []string{"own bucket", "own object", "cross bucket"} {
		t.Run(location, func(t *testing.T) {
			target, r, configuration, raw, now := backupWriterFixture(t, BackupHome)
			var w map[string]any
			_ = json.Unmarshal(raw, &w)
			policies := w["resources"].([]any)[0].(map[string]any)["policies"].([]any)
			pi, ri := 0, 0
			value := false
			request := r.Home
			if location == "own object" {
				ri = 1
			}
			if location == "cross bucket" {
				pi = 1
				request = r.DR
				value = true
			}
			x := policies[pi].(map[string]any)["rules"].([]any)[ri].(map[string]any)
			expression := "resource.matchTagId('" + request.TagKeyID + "', '" + request.TagValueID + "')"
			x["condition"] = expression
			x["conditionExplanation"] = map[string]any{"value": value, "evaluationStates": []any{map[string]any{"end": len(expression), "value": value}}}
			d, proof, err := parseBackupWriterNoDeny(backupBucketJSON(t, w), target, r, configuration, now, nil)
			if err == nil || proof != nil || d != (backupAccessDecision{}) {
				t.Fatal("contradictory tag evidence accepted")
			}
		})
	}
}
