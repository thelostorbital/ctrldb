// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEscrowInheritanceReadsEveryScopeAndRejectsUncertainty(t *testing.T) {
	for _, fault := range []string{"none", "reader", "conditional-reader", "policy-drift", "role-drift", "ancestry-drift", "parent-denied", "role-denied", "malformed-policy", "canceled", "expired"} {
		t.Run(fault, func(t *testing.T) {
			r, desired := escrowMetadataFixture(t)
			c, sdk := testReadClient(t, "valid", 30*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			ancestry := `[{"id":"example-project","type":"project"},{"id":"123","type":"folder"},{"id":"456","type":"organization"}]`
			last := ancestry
			if fault == "ancestry-drift" {
				last = strings.ReplaceAll(last, `"456"`, `"789"`)
			}
			scriptResponseSequence(t, sdk, "projects_get-ancestors_example-project", ancestry, ancestry, ancestry, last)
			empty := `{"version":1,"etag":"c3ludGhldGlj","bindings":[]}`
			scriptResponse(t, sdk, "projects_get-iam-policy_example-project", empty, 0)
			scriptResponse(t, sdk, "resource-manager_folders_get-iam-policy_123", empty, 0)
			policy := map[string]any{"version": 1, "etag": "c3ludGhldGlj", "bindings": []any{map[string]any{"role": "roles/viewer", "members": []string{"group:operators@example.invalid"}}}}
			if fault == "conditional-reader" {
				policy["version"] = 3
				policy["bindings"].([]any)[0].(map[string]any)["condition"] = map[string]string{"title": "synthetic", "expression": "false"}
			}
			firstPolicy := string(escrowTestJSON(t, policy))
			if fault == "policy-drift" {
				policy["etag"] = "Y2hhbmdlZA=="
			}
			if fault == "malformed-policy" {
				firstPolicy = `{"etag":"c3ludGhldGlj","bindings":null}`
			}
			scriptResponseSequence(t, sdk, "organizations_get-iam-policy_456", firstPolicy, string(escrowTestJSON(t, policy)))
			if fault == "parent-denied" {
				scriptResponse(t, sdk, "organizations_get-iam-policy_456.1", "", 1)
			}
			permissions := []string{"storage.buckets.get"}
			if fault == "reader" || fault == "conditional-reader" {
				permissions = append(permissions, "secretmanager.versions.access")
			}
			role := map[string]any{"name": "roles/viewer", "stage": "GA", "etag": "c3ludGhldGlj", "includedPermissions": permissions}
			firstRole := string(escrowTestJSON(t, role))
			if fault == "role-drift" {
				role["etag"] = "Y2hhbmdlZA=="
			}
			scriptResponseSequence(t, sdk, "iam_roles_describe_roles_viewer", firstRole, string(escrowTestJSON(t, role)))
			if fault == "role-denied" {
				scriptResponse(t, sdk, "iam_roles_describe_roles_viewer.1", "", 1)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			if fault == "expired" {
				calls := 0
				c.clock = func() time.Time {
					calls++
					if calls == 1 {
						return fixedClock()
					}
					return fixedClock().Add(time.Hour)
				}
			}
			got, err := c.ObserveEscrowInheritance(ctx, "operator@example.invalid", r.Configuration)
			valid := fault == "none" || fault == "reader" || fault == "conditional-reader"
			if valid {
				if err != nil || got.SHA256() == "" {
					t.Fatal("complete observation refused", err)
				}
				if !got.Matches("operator@example.invalid", desired, fixedClock()) || got.Matches("foreign@example.invalid", desired, fixedClock()) || got.Matches("operator@example.invalid", desired, fixedClock().Add(time.Hour)) {
					t.Fatal("diagnostic evidence scope or expiry mismatch")
				}
				if got.NoReaderGrants("operator@example.invalid", desired, fixedClock()) != (fault == "none") {
					t.Fatal("reader grant misclassified")
				}
				blocking := got.BlockingRoles("operator@example.invalid", desired, fixedClock())
				if fault == "none" && len(blocking) != 0 || fault != "none" && (len(blocking) != 1 || blocking[0] != "roles/viewer") {
					t.Fatal("blocking roles misclassified", blocking)
				}
				if len(blocking) != 0 {
					blocking[0] = "changed"
					if got.BlockingRoles("operator@example.invalid", desired, fixedClock())[0] != "roles/viewer" {
						t.Fatal("blocking roles share mutable storage")
					}
				}
				if len(got.BlockingRoles("foreign@example.invalid", desired, fixedClock())) != 0 || len(got.BlockingRoles("operator@example.invalid", desired, fixedClock().Add(time.Hour))) != 0 {
					t.Fatal("foreign or expired blocking-role diagnostic")
				}
				if got.NoReaderGrants("foreign@example.invalid", desired, fixedClock()) || got.NoReaderGrants("operator@example.invalid", desired, fixedClock().Add(time.Minute)) {
					t.Fatal("foreign/expired clearance")
				}
				data := got.JSON()
				data[0] = '!'
				if got.JSON()[0] != '{' || !bytes.Contains(got.JSON(), []byte(`"MutationAuthorized":false`)) {
					t.Fatal("mutable or overstated evidence")
				}
			} else if err == nil || got.SHA256() != "" {
				t.Fatal("uncertainty returned evidence")
			}
			log, logErr := os.ReadFile(filepath.Join(sdk, "commands.log"))
			if fault == "canceled" {
				if !os.IsNotExist(logErr) {
					t.Fatal("canceled observation dispatched")
				}
				return
			}
			if logErr != nil {
				t.Fatal(logErr)
			}
			text := string(log)
			for _, verb := range []string{"set-iam-policy", " create ", " delete ", "versions access"} {
				if strings.Contains(text, verb) {
					t.Fatal("inheritance observer mutated or accessed payload")
				}
			}
			if valid && (strings.Count(text, "projects get-ancestors ") != 4 || strings.Count(text, "organizations get-iam-policy ") != 2 || strings.Count(text, "iam roles describe ") != 2) {
				t.Fatal("incomplete ancestry/policy/role reads")
			}
		})
	}
}

func TestEscrowInheritedRoleWorkersPreserveOrderAndDiscardPartialResults(t *testing.T) {
	for _, failure := range []bool{false, true} {
		t.Run(fmt.Sprint(failure), func(t *testing.T) {
			c, sdk := testReadClient(t, "valid", 30*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			names := []string{}
			for i := 0; i < 9; i++ {
				name := fmt.Sprintf("roles/synthetic%d", i)
				names = append(names, name)
				role := map[string]any{"name": name, "stage": "GA", "etag": "c3ludGhldGlj", "includedPermissions": []string{"storage.buckets.get"}}
				code := 0
				if failure && i == 4 {
					code = 1
				}
				scriptResponse(t, sdk, "iam_roles_describe_"+strings.ReplaceAll(name, "/", "_"), string(escrowTestJSON(t, role)), code)
			}
			got, err := c.readEscrowInheritedRoles(context.Background(), commandContext{account: "operator@example.invalid", project: "example-project"}, names, "")
			if failure {
				if err == nil || got != nil {
					t.Fatal("partial worker result escaped")
				}
				return
			}
			if err != nil || len(got) != len(names) {
				t.Fatal("complete role set missing", err)
			}
			for i, row := range got {
				if row.Name != names[i] || row.SHA256 == "" || row.Reader {
					t.Fatal("worker reordered or misclassified a role")
				}
			}
		})
	}
}
