// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBackupDenyReadUsesPinnedIdentityAndRejectsWriterDrift(t *testing.T) {
	for _, fault := range []string{"none", "wrong project number", "writer replacement", "writer changed after policy", "user key", "policy replacement", "permission denied", "expired", "wrong tag project", "wrong tag class", "missing binding", "inherited binding", "duplicate binding", "tag drift", "tag permission denied", "null tag etag", "wrong case tag"} {
		t.Run(fault, func(t *testing.T) {
			client, sdk := testReadClient(t, "valid", 5*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			now := time.Date(2026, 9, 18, 0, 1, 0, 0, time.UTC)
			client.clock = func() time.Time { return now }
			request := backupDenyFixture(t, BackupHome)
			request.ProjectNumber = "123456789"
			backupTagResponses(t, sdk, request, fault)
			policy, err := RenderBackupDenyPolicy(request)
			if err != nil {
				t.Fatal(err)
			}
			writer := request.Writer
			if fault == "writer replacement" {
				writer.UniqueID = "223456789012345678901"
			}
			encoded, err := json.Marshal(writer)
			if err != nil {
				t.Fatal(err)
			}
			writerKey := "iam_service-accounts_describe_" + request.Writer.Email
			if fault == "writer changed after policy" {
				replacement := writer
				replacement.UniqueID = "223456789012345678901"
				changed, err := json.Marshal(replacement)
				if err != nil {
					t.Fatal(err)
				}
				scriptResponseSequence(t, sdk, writerKey, string(encoded), string(changed))
			} else {
				scriptResponse(t, sdk, writerKey, string(encoded), 0)
			}
			keys := "[]"
			if fault == "user key" {
				keys = `[{"name":"synthetic-user-key","keyType":"USER_MANAGED"}]`
			}
			scriptResponse(t, sdk, "iam_service-accounts_keys_list", keys, 0)
			response := backupPolicyResponse(t, policy)
			if fault == "policy replacement" {
				response["uid"] = "replacement-policy-uid"
			}
			data, err := json.Marshal(response)
			if err != nil {
				t.Fatal(err)
			}
			exitCode := 0
			if fault == "permission denied" {
				exitCode = 1
			}
			scriptResponse(t, sdk, "iam_policies_get_"+request.PolicyID, string(data), exitCode)
			if fault == "wrong project number" {
				request.ProjectNumber = "223456789"
			}
			if fault == "expired" {
				calls := 0
				client.clock = func() time.Time {
					calls++
					if calls > 1 {
						return now.Add(2 * time.Minute)
					}
					return now
				}
			}
			got, err := client.ObserveBackupDeny(context.Background(), "operator@example.invalid", request, "synthetic-policy-uid")
			if (err == nil) != (fault == "none") {
				t.Fatal("protection discovery mismatch", fault, err)
			}
			if fault != "none" && got != (BackupDenyObservation{}) {
				t.Fatal("failed discovery returned usable observation")
			}
			commands, readErr := os.ReadFile(filepath.Join(sdk, "commands.log"))
			if readErr != nil {
				t.Fatal(readErr)
			}
			for _, verb := range []string{" create ", " update ", " delete ", " set-iam-policy ", " add-iam-policy-binding "} {
				if strings.Contains(string(commands), verb) {
					t.Fatal("read-only discovery mutated IAM")
				}
			}
			if fault == "none" {
				if got.BindingSHA256 != policy.BindingSHA256() || got.ObservedAt != now || got.Tags.SHA256 == "" {
					t.Fatal("observation lost binding")
				}
				text := string(commands)
				if strings.Count(text, "iam service-accounts describe ") != 2 || strings.Count(text, "iam service-accounts keys list ") != 2 || !strings.Contains(text, "--attachment-point=cloudresourcemanager.googleapis.com/projects/123456789") || !strings.Contains(text, "--kind=denypolicies") || !strings.Contains(text, "--account=operator@example.invalid") || !strings.Contains(text, "--project=example-project") {
					t.Fatal("identity bracket or exact attachment changed")
				}
			}
		})
	}
}

func backupTagResponses(t *testing.T, sdk string, r BackupDenyRequest, fault string) {
	t.Helper()
	// The project the tags belong to has the request's project number.
	scriptResponse(t, sdk, "projects_describe_"+r.Configuration.Project(), `{"projectId":"`+r.Configuration.Project()+`","projectNumber":"`+r.ProjectNumber+`","lifecycleState":"ACTIVE"}`, 0)
	target, err := backupTarget(r)
	if err != nil {
		t.Fatal(err)
	}
	key := map[string]any{"name": r.TagKeyID, "parent": "projects/" + r.ProjectNumber, "shortName": target.key, "namespacedName": r.Configuration.Project() + "/" + target.key, "etag": "fictional-etag", "createTime": "2026-09-18T00:00:00Z", "updateTime": "2026-09-18T00:00:01Z"}
	value := map[string]any{"name": r.TagValueID, "parent": r.TagKeyID, "shortName": r.Class, "namespacedName": r.Configuration.Project() + "/" + target.key + "/" + r.Class, "etag": "fictional-etag", "createTime": "2026-09-18T00:00:00Z", "updateTime": "2026-09-18T00:00:01Z"}
	parent := "//storage.googleapis.com/projects/_/buckets/" + target.bucket
	binding := map[string]any{"name": "tagBindings/" + url.PathEscape(parent) + "/" + r.TagValueID, "parent": parent, "tagValue": r.TagValueID}
	switch fault {
	case "wrong tag project":
		key["parent"] = "projects/another-project"
	case "wrong tag class":
		value["shortName"] = BackupDR
	case "inherited binding":
		binding["parent"] = "//cloudresourcemanager.googleapis.com/projects/" + r.ProjectNumber
	case "null tag etag":
		key["etag"] = nil
	case "wrong case tag":
		key["Name"] = key["name"]
		delete(key, "name")
	}
	encode := func(v any) string {
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return string(b)
	}
	keyCommand := "resource-manager_tags_keys_describe_" + strings.ReplaceAll(r.TagKeyID, "/", "_")
	if fault == "tag drift" {
		original := encode(key)
		key["etag"] = "changed-etag"
		scriptResponseSequence(t, sdk, keyCommand, original, encode(key))
	} else {
		scriptResponse(t, sdk, keyCommand, encode(key), 0)
	}
	scriptResponse(t, sdk, "resource-manager_tags_values_describe_"+strings.ReplaceAll(r.TagValueID, "/", "_"), encode(value), 0)
	bindings := []map[string]any{binding}
	if fault == "missing binding" {
		bindings = []map[string]any{}
	}
	if fault == "duplicate binding" {
		bindings = append(bindings, binding)
	}
	exitCode := 0
	if fault == "tag permission denied" {
		exitCode = 1
	}
	scriptResponse(t, sdk, "resource-manager_tags_bindings_list", encode(bindings), exitCode)
}
