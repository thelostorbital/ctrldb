// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"slices"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/observation"
)

func TestPlanRequiresBackupPolicyIdentities(t *testing.T) {
	for _, tc := range []struct{ name, destructive, missing string }{
		{"operator in user mode", "user", "ctrldb-operator@example-project.iam.gserviceaccount.com"},
		{"destructive service account", "ctrldb-destroy@example-project.iam.gserviceaccount.com", "ctrldb-destroy@example-project.iam.gserviceaccount.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request, seed := requestFixtureWith(t, func(s string) string {
				return strings.Replace(s, "destructiveIdentity: user", "destructiveIdentity: "+tc.destructive, 1)
			})
			if _, err := Compile(request); err != nil {
				t.Fatal("existing prerequisites refused", err)
			}
			seed.Resources = slices.DeleteFunc(seed.Resources, func(r observation.Resource) bool { return r.Name == tc.missing })
			inventory, err := observation.NewProvisioningInventory(seed, request.Configuration.Revision())
			if err != nil {
				t.Fatal(err)
			}
			request.Inventory = inventory
			plan, err := Compile(request)
			if err == nil || !strings.Contains(err.Error(), "backup policy service account "+tc.missing+" is absent") {
				t.Fatal("missing prerequisite accepted", err)
			}
			if len(plan.JSON()) != 0 {
				t.Fatal("rejected request emitted a plan")
			}
		})
	}
}

func TestPrerequisiteServiceAccountsDeduplicate(t *testing.T) {
	request, _ := requestFixtureWith(t, func(s string) string {
		return strings.Replace(s, "destructiveIdentity: user", "destructiveIdentity: ctrldb-operator@example-project.iam.gserviceaccount.com", 1)
	})
	accounts, err := PrerequisiteServiceAccounts(request.Configuration)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"ctrldb-operator@example-project.iam.gserviceaccount.com", "example-api@example-project.iam.gserviceaccount.com"}
	if !slices.Equal(accounts, want) {
		t.Fatalf("prerequisites = %v, want %v", accounts, want)
	}
}
