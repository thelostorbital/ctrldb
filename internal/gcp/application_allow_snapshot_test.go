// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	applicationAllowAncestry      = `[{"id":"example-project","type":"project"},{"id":"987654321","type":"organization"}]`
	applicationAllowSecretPolicy  = `{"version":1,"etag":"c3ludGhldGlj","bindings":[{"role":"projects/example-project/roles/writer","members":["serviceAccount:writer@example-project.iam.gserviceaccount.com"]},{"role":"roles/secretmanager.secretAccessor","members":["serviceAccount:reader@example-project.iam.gserviceaccount.com"]}]}`
	applicationAllowProjectPolicy = `{"version":1,"etag":"project-etag","bindings":[{"role":"roles/owner","members":["user:operator@example.invalid"]}]}`
	applicationAllowOrgPolicy     = `{"version":3,"etag":"org-etag","bindings":[{"role":"roles/iam.securityAdmin","members":["group:admins@example.invalid"],"condition":{"expression":"false","title":"never"}}]}`
	applicationAllowWriterRole    = `{"name":"projects/example-project/roles/writer","etag":"writer-etag","stage":"GA","includedPermissions":["secretmanager.versions.add"]}`
	applicationAllowSecurityRole  = `{"name":"roles/iam.securityAdmin","etag":"security-etag","stage":"GA","includedPermissions":["secretmanager.secrets.getIamPolicy","secretmanager.secrets.setIamPolicy"]}`
	applicationAllowAccessorRole  = `{"name":"roles/secretmanager.secretAccessor","etag":"accessor-etag","stage":"GA","includedPermissions":["secretmanager.versions.access"]}`
)

// scriptApplicationAllowReads answers the official-client ancestry, policy
// and role reads of one complete allow snapshot from the fixture gcloud
// config, each response repeated for the given number of snapshots.
func scriptApplicationAllowReads(t *testing.T, sdk string, snapshots int, policy, org string, roles map[string]string) {
	t.Helper()
	repeat := func(s string, n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = s
		}
		return out
	}
	scriptResponseSequence(t, sdk, "projects_get-ancestors_example-project", repeat(applicationAllowAncestry, 3*snapshots)...)
	scriptResponseSequence(t, sdk, "secrets_get-iam-policy_example-secret", repeat(policy, snapshots)...)
	scriptResponseSequence(t, sdk, "projects_get-iam-policy_example-project", repeat(applicationAllowProjectPolicy, snapshots)...)
	scriptResponseSequence(t, sdk, "organizations_get-iam-policy_987654321", repeat(org, snapshots)...)
	for key, role := range roles {
		scriptResponseSequence(t, sdk, key, repeat(role, snapshots)...)
	}
}

func applicationAllowRoleFixtures() map[string]string {
	return map[string]string{
		"iam_roles_describe_writer":                             applicationAllowWriterRole,
		"iam_roles_describe_roles_iam.securityAdmin":            applicationAllowSecurityRole,
		"iam_roles_describe_roles_secretmanager.secretAccessor": applicationAllowAccessorRole,
	}
}

// The snapshot reads cross the official-client boundary afresh every time.
// Invalid requests never reach the provider; any failure or drift returns no
// evidence.
func TestApplicationAllowOfficialClientReadsAreFresh(t *testing.T) {
	for _, fault := range []string{"none", "canceled", "foreign-secret", "bad-principal", "unknown-role-stage", "role-failure", "ancestry-drift", "null-condition", "policy-failure"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk := testReadClient(t, "valid", 5*time.Second)
			c.reuseIdentities()
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			roles := applicationAllowRoleFixtures()
			org := applicationAllowOrgPolicy
			switch fault {
			case "unknown-role-stage":
				roles["iam_roles_describe_roles_iam.securityAdmin"] = strings.Replace(applicationAllowSecurityRole, `"stage":"GA"`, `"stage":"FUTURE"`, 1)
			case "null-condition":
				org = strings.Replace(org, `{"expression":"false","title":"never"}`, `null`, 1)
			}
			snapshots := 1
			if fault == "none" {
				snapshots = 2
			}
			scriptApplicationAllowReads(t, sdk, snapshots, applicationAllowSecretPolicy, org, roles)
			switch fault {
			case "role-failure":
				scriptResponse(t, sdk, "iam_roles_describe_roles_secretmanager.secretAccessor.1", "", 1)
			case "policy-failure":
				scriptResponse(t, sdk, "organizations_get-iam-policy_987654321.1", "", 1)
			case "ancestry-drift":
				scriptResponse(t, sdk, "projects_get-ancestors_example-project.2", `[{"id":"example-project","type":"project"},{"id":"987654322","type":"organization"}]`, 0)
			}
			reader, err := c.prepareBackupAccessReader(context.Background(), commandContext{account: "operator@example.invalid", project: "example-project", projectNumber: "123456789"})
			if err != nil {
				t.Fatal(err)
			}
			secret := "projects/123456789/secrets/example-secret"
			if fault == "foreign-secret" {
				secret = "projects/987654321/secrets/example-secret"
			}
			principals := []string{"writer@example-project.iam.gserviceaccount.com", "reader@example-project.iam.gserviceaccount.com"}
			if fault == "bad-principal" {
				principals[0] = "group:admins@example.invalid"
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			before := len(commandLog(t, sdk))
			got, err := reader.readApplicationAllowSnapshot(ctx, secret, principals)
			if fault == "none" {
				if err != nil || !got.noGrant(principals[0], "secretmanager.versions.access") || len(got.Policies) != 3 || len(got.Roles) != 3 || !slices.Equal(got.Ancestors, []backupAuditAncestor{{ID: "123456789", Type: "project"}, {ID: "987654321", Type: "organization"}}) {
					t.Fatal("complete read failed", err)
				}
				if got.Policies[0].Scope != secret || got.Policies[1].Scope != "projects/123456789" || got.Policies[2].Scope != "organizations/987654321" {
					t.Fatal("policy scopes changed", got.Policies)
				}
				again, err := reader.readApplicationAllowSnapshot(ctx, secret, principals)
				a, _ := json.Marshal(got)
				b, _ := json.Marshal(again)
				if err != nil || string(a) != string(b) {
					t.Fatal("fresh repeat failed", err)
				}
				log := strings.Join(commandLog(t, sdk)[before:], "\n")
				if strings.Count(log, "projects get-ancestors ") != 6 || strings.Count(log, "secrets get-iam-policy ") != 2 || strings.Count(log, "organizations get-iam-policy ") != 2 || strings.Count(log, "iam roles describe ") != 6 {
					t.Fatal("snapshot reused cached reads", log)
				}
				return
			}
			if err == nil || len(got.Policies) != 0 || len(got.Roles) != 0 {
				t.Fatal("partial evidence escaped")
			}
			if slices.Contains([]string{"canceled", "foreign-secret", "bad-principal"}, fault) && len(commandLog(t, sdk)) != before {
				t.Fatal("invalid request reached the provider")
			}
		})
	}
}

func applicationAllowSnapshotFixture(t *testing.T) applicationAllowSnapshot {
	t.Helper()
	snapshot := applicationAllowSnapshot{Ancestors: []backupAuditAncestor{{ID: "123456789", Type: "project"}, {ID: "987654321", Type: "organization"}}}
	for i, raw := range []string{applicationAllowSecretPolicy, applicationAllowProjectPolicy, applicationAllowOrgPolicy} {
		policy, err := applicationAllowPolicy([]byte(raw))
		if err != nil {
			t.Fatal("policy fixture", i, err)
		}
		scope := []string{"projects/123456789/secrets/example-secret", "projects/123456789", "organizations/987654321"}[i]
		snapshot.Policies = append(snapshot.Policies, applicationScopedAllowPolicy{scope, policy})
	}
	for _, raw := range []string{applicationAllowWriterRole, applicationAllowSecurityRole, applicationAllowAccessorRole} {
		var name struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal([]byte(raw), &name)
		role, err := parseInheritedRole([]byte(raw), name.Name)
		if err != nil {
			t.Fatal("role fixture", err)
		}
		snapshot.Roles = append(snapshot.Roles, role)
	}
	return snapshot
}

func TestApplicationAllowCompleteSnapshotNoGrant(t *testing.T) {
	snapshot := applicationAllowSnapshotFixture(t)
	principals := []string{"writer@example-project.iam.gserviceaccount.com", "reader@example-project.iam.gserviceaccount.com"}
	if names := applicationAllowRoleNames(snapshot.Policies, principals); !slices.Equal(names, []string{"projects/example-project/roles/writer", "roles/iam.securityAdmin", "roles/secretmanager.secretAccessor"}) {
		t.Fatal("missing potential role or unrelated explicit user role included", names)
	}
	for _, test := range []struct {
		principal, permission string
		noGrant               bool
	}{
		{principals[0], "secretmanager.versions.access", true},
		{principals[0], "secretmanager.versions.add", false},
		{principals[1], "secretmanager.versions.access", false},
		{principals[1], "secretmanager.versions.add", true},
		{principals[1], "secretmanager.versions.disable", true},
		{principals[0], "secretmanager.secrets.setIamPolicy", false},
		{principals[1], "secretmanager.secrets.setIamPolicy", false},
		{principals[0], "storage.objects.delete", false},
		{principals[0], "secretmanager.", false},
		{"", "secretmanager.versions.access", false},
	} {
		if snapshot.noGrant(test.principal, test.permission) != test.noGrant {
			t.Fatal("incorrect absence inference", test)
		}
	}
	// A relevant role cannot be omitted, even when every supplied role lacks
	// the permission. Neither a false condition nor an unknown group proves it.
	snapshot.Roles = snapshot.Roles[:1]
	if snapshot.noGrant(principals[1], "secretmanager.versions.disable") {
		t.Fatal("missing role interpreted as no grant")
	}
	// An incomplete policy set is never evidence of absence.
	snapshot = applicationAllowSnapshotFixture(t)
	snapshot.Policies = snapshot.Policies[:2]
	if snapshot.noGrant(principals[0], "secretmanager.versions.access") {
		t.Fatal("incomplete policy set interpreted as no grant")
	}
}

func TestApplicationAllowUnknownMembershipRemainsPossible(t *testing.T) {
	principal := "reader@example-project.iam.gserviceaccount.com"
	for _, member := range []string{"allUsers", "allAuthenticatedUsers", "group:admins@example.invalid", "domain:example.invalid", "principalSet://iam.googleapis.com/projects/123456789/type/ServiceAccount", "deleted:serviceAccount:reader@example-project.iam.gserviceaccount.com?uid=123456789", "future:identity", "serviceAccount:malformed", "user:malformed", "serviceAccount:" + principal, "user:" + principal} {
		if !applicationAllowMemberMayMatch(member, principal) {
			t.Fatal("unknown or matching member excluded", member)
		}
	}
	for _, member := range []string{"user:operator@example.invalid", "serviceAccount:writer@example-project.iam.gserviceaccount.com", "serviceAccount:service-123456789@gcp-sa-monitoring.iam.gserviceaccount.com", "serviceAccount:123456789-compute@developer.gserviceaccount.com"} {
		if applicationAllowMemberMayMatch(member, principal) {
			t.Fatal("distinct explicit identity not distinguished", member)
		}
	}
}

func TestApplicationAllowRejectsIncompletePolicies(t *testing.T) {
	raw := applicationAllowOrgPolicy
	if _, err := applicationAllowPolicy([]byte(raw)); err != nil {
		t.Fatal("complete policy refused", err)
	}
	for name, bad := range map[string]string{
		"empty": "", "null": "null", "trailing": raw + `{}`,
		"unknown":        strings.Replace(raw, `"version":3`, `"version":3,"future":true`, 1),
		"duplicate":      strings.Replace(raw, `"version":3`, `"version":3,"version":1`, 1),
		"null bindings":  `{"version":1,"etag":"x","bindings":null}`,
		"null condition": strings.Replace(raw, `{"expression":"false","title":"never"}`, `null`, 1),
		"missing etag":   strings.Replace(raw, `"etag":"org-etag",`, ``, 1),
		"condition v1":   strings.Replace(raw, `"version":3`, `"version":1`, 1),
		"folded role":    strings.Replace(raw, `"role":`, `"Role":`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := applicationAllowPolicy([]byte(bad)); err == nil {
				t.Fatal("incomplete policy evidence accepted")
			}
		})
	}
}
