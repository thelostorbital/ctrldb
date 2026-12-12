// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import "testing"

func TestSecretInventoryBindsNumericProjectToVerifiedProject(t *testing.T) {
	number, err := verifiedProjectNumber([]byte(`{"projectId":"example-project","projectNumber":"123456789","lifecycleState":"ACTIVE"}`), "example-project")
	if err != nil {
		t.Fatal(err)
	}
	command := commandContext{project: "example-project", projectNumber: number}
	for _, parent := range []string{"example-project", number} {
		resources, err := parseSecrets([]byte(`[{"name":"projects/`+parent+`/secrets/synthetic-app"}]`), command)
		if err != nil || len(resources) != 1 || resources[0].ProviderID != "projects/example-project/secrets/synthetic-app" {
			t.Fatalf("resources=%+v err=%v", resources, err)
		}
	}
	for _, name := range []string{"projects/987654321/secrets/synthetic-app", "projects/foreign-project/secrets/synthetic-app", "projects/123456789/secrets/", "projects/123456789/secrets/synthetic-app/versions/1"} {
		if _, err := parseSecrets([]byte(`[{"name":"`+name+`"}]`), command); err == nil {
			t.Fatalf("accepted %s", name)
		}
	}
	command.projectNumber = ""
	if _, err := parseSecrets([]byte(`[{"name":"projects/123456789/secrets/synthetic-app"}]`), command); err == nil {
		t.Fatal("accepted unverified project-number mapping")
	}
}

func TestProjectNumberMappingRejectsAmbiguousIdentity(t *testing.T) {
	for _, number := range []string{"", "0", "0123", "-1", "1/foreign", "18446744073709551616"} {
		if _, err := verifiedProjectNumber([]byte(`{"projectId":"example-project","projectNumber":"`+number+`","lifecycleState":"ACTIVE"}`), "example-project"); err == nil {
			t.Fatalf("accepted %q", number)
		}
	}
	if _, err := verifiedProjectNumber([]byte(`{"projectId":"foreign-project","projectNumber":"123456789","lifecycleState":"ACTIVE"}`), "example-project"); err == nil {
		t.Fatal("accepted foreign project mapping")
	}
}
