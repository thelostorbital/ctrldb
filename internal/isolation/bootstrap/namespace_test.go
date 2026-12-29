// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"strings"
	"testing"
)

func TestCompileBindsSessionNamespaceIntoPlanAndPermissions(t *testing.T) {
	original := validCompileRequest(t)
	request := validCompileRequest(t)
	request.Configuration = validHarnessConfiguration(t, "ctrldb-test-abcdef12-")
	// A namespace change invalidates the previously approved permission proof.
	if _, err := Compile(request); err == nil {
		t.Fatal("old permission tuples survived namespace change")
	}
	grants, err := ExpectedPermissionGrants(request.Configuration, testAccount)
	if err != nil {
		t.Fatal(err)
	}
	request.Permissions.Grants = grants
	refreshPermissionRevision(t, &request.Permissions)
	plan, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	before, err := Compile(original)
	if err != nil {
		t.Fatal(err)
	}
	if before.DocumentHash() == plan.DocumentHash() || before.Plan().PlanHash == plan.Plan().PlanHash {
		t.Fatal("namespace change retained approval hash")
	}
	desired := plan.DesiredState()
	if desired.Router != "ctrldb-test-abcdef12-router" || desired.OperatorRole != "ctrldbTestOperator_abcdef12" {
		t.Fatalf("unscoped desired state: %#v", desired)
	}
	for _, binding := range desired.IAMIdentities.ProjectBindings {
		if binding.Condition != nil && !strings.Contains(binding.Condition.Expression, request.Configuration.NamePrefix()) {
			t.Fatal("unscoped mutation condition")
		}
	}
	encoded, err := plan.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseCompiledPlan(encoded)
	if err != nil || parsed.DocumentHash() != plan.DocumentHash() {
		t.Fatalf("namespace plan cannot roundtrip: %v", err)
	}
}
