// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"testing"
	"time"
)

// A valid approval and a reviewed bucket name cannot substitute for original
// in-process creation custody, even with a plausible owner path and body.
func TestDeploymentAuditOwnerInsertRefusesMissingCustody(t *testing.T) {
	_, _, approval, original, _ := deploymentControlAccessFixture(t)
	target := sdkDeploymentAuditOwnerInsertTarget{Approval: approval, Bucket: original.Identity.Name, Object: "operations/staging/op-1111111111111111/deployment/owner.json", Content: []byte(`{"Schema":"DeploymentAuditOwnerIntentV1"}`)}
	if raw, err := target.requestJSON(fixedClock()); err == nil || len(raw) != 0 {
		t.Fatal("missing custody produced a write request")
	}
	if d, err := parseDeploymentAuditOwnerSubmission([]byte(`{}`), target, fixedClock(), fixedClock().Add(time.Second)); err == nil || d.Generation != 0 {
		t.Fatal("missing custody accepted insertion")
	}
}
