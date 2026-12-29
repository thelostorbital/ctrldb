// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func escrowRoleFixture(t *testing.T) map[string]any {
	t.Helper()
	d, err := IAMEscrowWriterRole("staging")
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"name": IAMCustomRoleName("example-project", d.ID), "title": d.Title, "description": d.Description, "includedPermissions": d.Permissions, "stage": d.Stage, "etag": "c3ludGhldGlj"}
}
func escrowPolicyFixture(role, writer string) map[string]any {
	return map[string]any{"version": 1, "etag": "c3ludGhldGlj", "bindings": []any{map[string]any{"role": role, "members": []string{"serviceAccount:" + writer}}}}
}
func TestEscrowIAMRefusesExtraPrivilegesAndAmbiguousPolicies(t *testing.T) {
	_, desired := escrowMetadataFixture(t)
	role := IAMCustomRoleName("example-project", desired.RoleID())
	for _, fault := range []string{"none", "reader", "foreign", "public", "conditional", "empty", "etag-only", "duplicate", "case", "null", "unknown"} {
		t.Run(fault, func(t *testing.T) {
			value := escrowPolicyFixture(role, desired.WriterServiceAccount())
			binding := value["bindings"].([]any)[0].(map[string]any)
			switch fault {
			case "reader":
				value["bindings"] = append(value["bindings"].([]any), map[string]any{"role": "roles/secretmanager.secretAccessor", "members": []string{"user:reader@example.invalid"}})
			case "foreign":
				binding["members"] = []string{"serviceAccount:foreign@example-project.iam.gserviceaccount.com"}
			case "public":
				binding["members"] = []string{"allUsers"}
			case "conditional":
				value["version"] = 3
				binding["condition"] = map[string]string{"expression": "true"}
			case "empty":
				value["bindings"] = []any{}
			case "etag-only":
				// Sanitized SDK560 empty direct-policy shape observed read-only.
				value = map[string]any{"etag": "c3ludGhldGlj"}
			case "null":
				value["bindings"] = nil
			case "unknown":
				value["allow"] = true
			}
			raw := escrowTestJSON(t, value)
			if fault == "duplicate" {
				raw = append([]byte(`{"version":1,`), raw[1:]...)
			}
			if fault == "case" {
				raw = bytes.Replace(raw, []byte(`"bindings"`), []byte(`"Bindings"`), 1)
			}
			got, err := parseEscrowPolicy(raw, role, desired.WriterServiceAccount())
			if fault == "none" {
				if err != nil || got == "" {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("unsafe policy accepted")
			}
		})
	}
	definition, _ := IAMEscrowWriterRole("staging")
	for _, fault := range []string{"none", "permission", "deleted", "stage", "name", "duplicate", "null"} {
		t.Run("role-"+fault, func(t *testing.T) {
			value := escrowRoleFixture(t)
			switch fault {
			case "permission":
				value["includedPermissions"] = []string{"secretmanager.versions.add", "secretmanager.versions.access"}
			case "deleted":
				value["deleted"] = true
			case "stage":
				value["stage"] = "DISABLED"
			case "name":
				value["name"] = "projects/foreign-project/roles/other"
			case "duplicate":
				value["includedPermissions"] = []string{"secretmanager.versions.add", "secretmanager.versions.add"}
			case "null":
				value["deleted"] = nil
			}
			got, err := parseEscrowRole(escrowTestJSON(t, value), "example-project", definition)
			if fault == "none" {
				if err != nil || got == "" {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("unsafe role accepted")
			}
		})
	}
}

func TestEscrowResourceIAMUsesFreshSinksAndRepeatedReadOnlyEvidence(t *testing.T) {
	for _, fault := range []string{"none", "policy-drift", "role-drift", "permission", "canceled", "expired-sinks", "foreign-account"} {
		t.Run(fault, func(t *testing.T) {
			request, desired := escrowMetadataFixture(t)
			client, sdk := testReadClient(t, "valid", 30*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			identities := []EscrowSinkIdentity{}
			for _, target := range desired.Secrets() {
				identity := EscrowSinkIdentity{target.Key, target.Name, fixedClock().Add(-time.Minute)}
				identities = append(identities, identity)
				name := strings.TrimPrefix(target.Name, "projects/example-project/secrets/")
				raw := string(escrowTestJSON(t, escrowSinkFixture(identity)))
				scriptResponseSequence(t, sdk, "secrets_describe_"+name, raw, raw)
				policy := escrowPolicyFixture(IAMCustomRoleName("example-project", desired.RoleID()), desired.WriterServiceAccount())
				first := string(escrowTestJSON(t, policy))
				if fault == "policy-drift" {
					policy["etag"] = "Y2hhbmdlZA=="
				}
				scriptResponseSequence(t, sdk, "secrets_get-iam-policy_"+name, first, string(escrowTestJSON(t, policy)))
			}
			role := escrowRoleFixture(t)
			first := string(escrowTestJSON(t, role))
			if fault == "role-drift" {
				role["etag"] = "Y2hhbmdlZA=="
			}
			key := "iam_roles_describe_" + desired.RoleID()
			scriptResponseSequence(t, sdk, key, first, first, string(escrowTestJSON(t, role)))
			if fault == "permission" {
				scriptResponse(t, sdk, key+".1", "", 1)
			}
			sinks, err := client.ObserveEscrowSinks(context.Background(), "operator@example.invalid", request.Configuration, identities)
			if err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(filepath.Join(sdk, "commands.log"))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			if fault == "expired-sinks" {
				client.clock = func() time.Time { return fixedClock().Add(time.Minute) }
			}
			account := "operator@example.invalid"
			if fault == "foreign-account" {
				account = "foreign@example.invalid"
			}
			got, err := client.ObserveEscrowResourceIAM(ctx, account, request.Configuration, sinks)
			if fault == "none" {
				if err != nil || !got.Matches(account, desired, fixedClock()) || got.Matches(account, desired, fixedClock().Add(time.Minute)) {
					t.Fatal("evidence failed", err)
				}
				if !bytes.Contains(got.JSON(), []byte(`"InheritedAccessVerified":false`)) {
					t.Fatal("overstated IAM proof")
				}
			} else if err == nil || got.SHA256() != "" {
				t.Fatal("invalid evidence accepted")
			}
			after, err := os.ReadFile(filepath.Join(sdk, "commands.log"))
			if err != nil {
				t.Fatal(err)
			}
			if fault == "canceled" || fault == "expired-sinks" || fault == "foreign-account" {
				if !bytes.Equal(before, after) {
					t.Fatal("invalid evidence dispatched provider")
				}
				return
			}
			delta := string(after[len(before):])
			for _, line := range strings.Split(delta, "\n") {
				if strings.HasPrefix(line, "secrets ") && !strings.HasPrefix(line, "secrets get-iam-policy ") {
					t.Fatal("unexpected secret command")
				}
			}
			if fault == "none" && (strings.Count(delta, "secrets get-iam-policy ") != 8 || strings.Count(delta, "iam roles describe ") != 3) {
				t.Fatal("incomplete IAM brackets")
			}
		})
	}
}
