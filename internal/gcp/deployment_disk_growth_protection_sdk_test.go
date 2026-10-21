// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func growthControllerProtectionSDK(t *testing.T, f growthReviewFixtureInputs, path string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	var state storageFactorySDKState
	if err != nil || json.Unmarshal(raw, &state) != nil {
		t.Fatal("provider state", err)
	}
	source, r := f.basis.source, f.basis.protection
	at := approvedAt(source.approval).Add(time.Minute)
	for i, request := range []BackupDenyRequest{r.Home, r.DR} {
		kind, bucket, uid := "backup", r.HomeBucket, r.HomePolicyUID
		if i == 1 {
			kind, bucket, uid = "dr-backup", r.DRBucket, r.DRPolicyUID
		}
		record, err := source.originalBackupRecord(kind)
		if err != nil {
			t.Fatal(err)
		}
		var wire map[string]any
		if json.Unmarshal(record.Result.Response, &wire) != nil {
			t.Fatal("bucket response")
		}
		wire["location"] = strings.ToUpper(bucket.Identity.Location)
		wire["softDeletePolicy"].(map[string]any)["effectiveTime"] = bucket.TimeCreated.Format(time.RFC3339Nano)
		scriptResponse(t, state.SDK, "storage_buckets_describe_gs:__"+bucket.Identity.Name, string(growthSourceJSON(t, wire)), 0)
		scriptResponse(t, state.SDK, "storage_buckets_get-iam-policy_gs:__"+bucket.Identity.Name, string(growthSourceJSON(t, backupIAMFixture(request))), 0)
		scriptResponse(t, state.SDK, "iam_service-accounts_describe_"+request.Writer.Email, string(growthSourceJSON(t, request.Writer)), 0)
		policy, err := RenderBackupDenyPolicy(request)
		if err != nil {
			t.Fatal(err)
		}
		body := backupPolicyResponse(t, policy)
		body["uid"], body["createTime"], body["updateTime"] = uid, at, at
		scriptResponse(t, state.SDK, "iam_policies_get_"+request.PolicyID, string(growthSourceJSON(t, body)), 0)
		target, err := backupTarget(request)
		if err != nil {
			t.Fatal(err)
		}
		key := map[string]any{"name": request.TagKeyID, "parent": "projects/" + request.ProjectNumber, "shortName": target.key, "namespacedName": request.Configuration.Project() + "/" + target.key, "etag": "key-etag", "createTime": at, "updateTime": at}
		value := map[string]any{"name": request.TagValueID, "parent": request.TagKeyID, "shortName": request.Class, "namespacedName": request.Configuration.Project() + "/" + target.key + "/" + request.Class, "etag": "value-etag", "createTime": at, "updateTime": at}
		scriptResponse(t, state.SDK, "resource-manager_tags_keys_describe_"+strings.ReplaceAll(request.TagKeyID, "/", "_"), string(growthSourceJSON(t, key)), 0)
		scriptResponse(t, state.SDK, "resource-manager_tags_values_describe_"+strings.ReplaceAll(request.TagValueID, "/", "_"), string(growthSourceJSON(t, value)), 0)
		parent := "//storage.googleapis.com/projects/_/buckets/" + bucket.Identity.Name
		binding := map[string]string{"name": "tagBindings/" + url.PathEscape(parent) + "/" + request.TagValueID, "parent": parent, "tagValue": request.TagValueID}
		scriptParentResponse(t, state.SDK, "resource-manager_tags_bindings_list", parent, string(growthSourceJSON(t, []any{binding})))
	}
	scriptResponse(t, state.SDK, "iam_service-accounts_keys_list", "[]", 0)
	scriptResponse(t, state.SDK, "projects_get-ancestors_"+source.inputs.Project, string(growthSourceJSON(t, []map[string]string{{"id": source.inputs.Project, "type": "project"}})), 0)
	scriptResponse(t, state.SDK, "projects_get-iam-policy_"+source.inputs.Project, backupAuditComplete, 0)
	probes, err := backupAccessProbes(source.inputs.Account, r)
	if err != nil {
		t.Fatal(err)
	}
	state.GrowthIAM = map[string]json.RawMessage{}
	for _, probe := range probes {
		target := sdkIAMContextTarget{Account: source.inputs.Account, Project: source.inputs.Project, ProjectNumber: source.number, Probe: probe.Probe}
		overall, allow, deny := "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED"
		switch probe.Expectation {
		case backupAccessDenied:
			overall, deny = "CANNOT_ACCESS", "DENY_ACCESS_STATE_DENIED"
		case backupAccessNoGrant:
			overall, allow = "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_NOT_GRANTED"
		}
		state.GrowthIAM[backupHash(growthSourceJSON(t, target))] = json.RawMessage(iamContextFixture(t, target, overall, allow, deny, "PAB_ACCESS_STATE_ALLOWED"))
		if probe.Expectation == backupAccessDenied {
			unresolved := iamContextFixture(t, target, "UNKNOWN_INFO", allow, "DENY_ACCESS_STATE_UNKNOWN_INFO", "PAB_ACCESS_STATE_ALLOWED")
			seedBackupDenySDKRow(t, &state, r, target, unresolved)
		}
	}
	if err := os.WriteFile(path, growthSourceJSON(t, state), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestDeploymentDiskGrowthProtectionThroughSDK(t *testing.T) {
	f := growthReviewFixture(t)
	c, _, path := growthControllerStorageSDK(t, f)
	growthControllerProtectionSDK(t, f, path)
	protection, err := c.readDiskGrowthProtection(context.Background(), f.basis.source)
	if err != nil || protection.SourceSHA256 != f.basis.sourceSHA || !protection.Access.MatchesConfiguration(f.basis.protection, f.basis.source.inputs.Account, c.clock().UTC()) {
		t.Fatal("concrete protection", err)
	}
	raw, err := os.ReadFile(path)
	var state storageFactorySDKState
	if err != nil || json.Unmarshal(raw, &state) != nil || len(state.Events) != 0 {
		t.Fatal("unexpected protection mutation", err)
	}
}
