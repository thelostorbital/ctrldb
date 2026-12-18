// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestInheritedRoleScopes(t *testing.T) {
	common := commandContext{account: "operator@example.invalid", project: "example-project"}
	for _, test := range []struct {
		name, organization, scope string
		valid                     bool
	}{
		{"roles/owner", "", "", true},
		{"projects/example-project/roles/escrow", "", "--project=example-project", true},
		{"organizations/123456789/roles/escrow", "123456789", "--organization=123456789", true},
		{"projects/foreign-project/roles/escrow", "", "", false},
		{"organizations/987654321/roles/escrow", "123456789", "", false},
		{"roles/owner/extra", "", "", false},
	} {
		args, err := inheritedRoleArguments(common, test.name, test.organization)
		if (err == nil) != test.valid {
			t.Fatal("role scope mismatch", test.name, err)
		}
		if !test.valid {
			continue
		}
		joined := strings.Join(args, " ")
		if !strings.Contains(joined, "--account=operator@example.invalid") || !strings.Contains(joined, "--format=json") {
			t.Fatal("missing explicit account or complete response")
		}
		if test.scope == "" {
			if strings.Contains(joined, "--project") || strings.Contains(joined, "--organization") {
				t.Fatal("global role incorrectly scoped")
			}
		} else if !strings.Contains(joined, test.scope) {
			t.Fatal("missing scope")
		}
	}
}

func inheritedRoleFixture(t *testing.T, permissions []string) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"name": "roles/owner", "title": "Synthetic owner", "description": "Synthetic fixture", "stage": "GA", "etag": "c3ludGhldGlj", "includedPermissions": permissions})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func TestInheritedRolePreservesLargeCompletePermissionSets(t *testing.T) {
	permissions := []string{"secretmanager.versions.access"}
	for i := 0; i < 14000; i++ {
		permissions = append(permissions, fmt.Sprintf("synthetic.resource.permission%d", i))
	}
	got, err := parseInheritedRole(inheritedRoleFixture(t, permissions), "roles/owner")
	if err != nil || len(got.Permissions) != len(permissions) {
		t.Fatal("large role truncated", err)
	}
	found := false
	for _, p := range got.Permissions {
		if p == "secretmanager.versions.access" {
			found = true
		}
	}
	if !found {
		t.Fatal("reader permission omitted")
	}
}
func TestInheritedRoleRefusesAmbiguousEvidence(t *testing.T) {
	raw := inheritedRoleFixture(t, []string{"secretmanager.versions.access"})
	for _, value := range [][]byte{
		[]byte("null"), []byte(`{"name":"roles/owner"}`),
		[]byte(strings.Replace(string(raw), `"stage":"GA"`, `"stage":"DISABLED"`, 1)),
		[]byte(strings.Replace(string(raw), `"name"`, `"Name"`, 1)),
		[]byte(strings.Replace(string(raw), `"etag":"c3ludGhldGlj"`, `"etag":null`, 1)),
		append([]byte(`{"deleted":true,`), raw[1:]...),
		append([]byte(`{"name":"roles/owner",`), raw[1:]...),
		inheritedRoleFixture(t, []string{"secretmanager.versions.access", "secretmanager.versions.access"}),
		append(raw, []byte(`{}`)...),
	} {
		if _, err := parseInheritedRole(value, "roles/owner"); err == nil {
			t.Fatal("ambiguous role accepted")
		}
	}
}
func TestInheritedRoleConnectedReadUsesGlobalScope(t *testing.T) {
	c, sdk := testReadClient(t, "valid", 30*time.Second)
	if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
		t.Fatal(err)
	}
	scriptResponse(t, sdk, "iam_roles_describe_roles_owner", string(inheritedRoleFixture(t, []string{"secretmanager.versions.access"})), 0)
	got, err := c.readInheritedRole(context.Background(), commandContext{account: "operator@example.invalid", project: "example-project"}, "roles/owner", "")
	if err != nil || len(got.Permissions) != 1 {
		t.Fatal("connected role read failed", err)
	}
	log, err := os.ReadFile(filepath.Join(sdk, "commands.log"))
	if err != nil {
		t.Fatal(err)
	}
	// The identity reads bracketing the role read are project-scoped; the role
	// read itself is one global predefined-role describe.
	var roleReads []string
	for _, line := range strings.Split(strings.TrimSpace(string(log)), "\n") {
		if strings.HasPrefix(line, "iam roles ") {
			roleReads = append(roleReads, line)
		}
	}
	if len(roleReads) != 1 || strings.Contains(roleReads[0], "--project=") || !strings.HasPrefix(roleReads[0], "iam roles describe roles/owner ") {
		t.Fatal("incorrect global role invocation", roleReads)
	}
}

func TestInheritedRoleAcceptsObservedPredefinedPermissionForms(t *testing.T) {
	// Public permission names from real predefined-role metadata; no environment
	// identity, policy binding or real etag is retained in this fixture.
	permissions := []string{"networkservices.route_views.get", "networkservices.route_views.list", "cloudonefs.isiloncloud.com/clusters.create", "cloudvolumesgcp-api.netapp.com/activeDirectories.create", "iam.googleapis.com/workloadIdentityPools.list", "secretmanager.versions.access"}
	got, err := parseInheritedRole(inheritedRoleFixture(t, permissions), "roles/owner")
	if err != nil || len(got.Permissions) != len(permissions) {
		t.Fatal("documented provider forms rejected", err)
	}
	for _, permission := range []string{"*", "secretmanager.versions.*", "service//resource.action", "service.resource. action", "service.resource.action\n", "../resource.action"} {
		if _, err := parseInheritedRole(inheritedRoleFixture(t, []string{permission}), "roles/owner"); err == nil {
			t.Fatal("malformed permission accepted")
		}
	}
}

// Opt-in replay of private read-only captures; no provider calls. The separate
// policy-derived role list supplies expected identities for every response.
func TestPrivateInheritedRoleCaptures(t *testing.T) {
	directory := os.Getenv("CTRLDB_PRIVATE_ROLE_CAPTURES")
	if directory == "" {
		t.Skip("private provider captures not requested")
	}
	raw, err := os.ReadFile(filepath.Join(directory, "roles.json"))
	if err != nil {
		t.Fatal("private role index unavailable")
	}
	var names []string
	if json.Unmarshal(raw, &names) != nil || len(names) == 0 {
		t.Fatal("invalid private role index")
	}
	for i, name := range names {
		raw, err := os.ReadFile(filepath.Join(directory, fmt.Sprintf("role-%02d.json", i)))
		if err != nil {
			t.Fatalf("capture %d unavailable", i)
		}
		got, err := parseInheritedRole(raw, name)
		if err != nil || got.Name != name {
			t.Fatalf("capture %d rejected", i)
		}
	}
	t.Logf("Validated %d private role captures without cloud calls", len(names))
}
