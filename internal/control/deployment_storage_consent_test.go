// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"testing"
)

func TestDeploymentStorageConsentBindsExactConsequences(t *testing.T) {
	p, old, clock := deploymentApprovalFixture(t)
	at := clock.Now()
	cost := costConsentFixture(old, at)
	guard := []byte(`{"policy":"reviewed-guard"}`)
	consent := DeploymentStorageConsent{guard, costConsentHash(guard), true, true}
	a, err := PrepareDeploymentStorageApproval(p, old.Scope().OperationID, old.Scope().Account, old.Scope().Project, old.Scope().PlanSHA256, cost, costConsentHash(cost), consent, at)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseDeploymentApproval(a.JSON())
	if err != nil {
		t.Fatal(err)
	}
	got, ok := parsed.StorageConsent()
	if !ok || !bytes.Equal(got.GuardPolicy, guard) || !parsed.ValidUntil().Equal(old.ValidUntil()) {
		t.Fatal("consent lost")
	}
	got.GuardPolicy[0] = 0
	guard[0] = 0
	if !a.ValidAt(at) {
		t.Fatal("aliased consent")
	}
	for _, fault := range []string{"hash", "retain", "trust", "guard"} {
		c, _ := a.StorageConsent()
		switch fault {
		case "hash":
			c.GuardSHA256 = ""
		case "retain":
			c.RetainBootstrapBuckets = false
		case "trust":
			c.TrustGuardAdministrators = false
		case "guard":
			c.GuardPolicy = nil
		}
		if _, err := PrepareDeploymentStorageApproval(p, old.Scope().OperationID, old.Scope().Account, old.Scope().Project, old.Scope().PlanSHA256, cost, costConsentHash(cost), c, at); err == nil {
			t.Fatal("missing consequence accepted", fault)
		}
	}
	if _, ok := old.StorageConsent(); ok {
		t.Fatal("old approval gained storage consent")
	}
}
