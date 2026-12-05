// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"testing"
	"time"
)

func TestHeartbeatCheckIsPendingOnlyWhileTheDeploymentIsNew(t *testing.T) {
	now := time.Date(2026, 10, 13, 12, 0, 0, 0, time.UTC)
	cases := map[string]struct {
		last, completed time.Time
		state           string
	}{
		"recent":              {now.Add(-4 * time.Minute), now.Add(-time.Hour), "verified"},
		"new, none yet":       {time.Time{}, now.Add(-5 * time.Minute), "pending"},
		"old, none":           {time.Time{}, now.Add(-time.Hour), "failed"},
		"stale":               {now.Add(-monitoringHeartbeatFresh - time.Second), now.Add(-time.Hour), "failed"},
		"new, stale earlier":  {now.Add(-monitoringHeartbeatFresh - time.Minute), now.Add(-time.Minute), "pending"},
		"from the future":     {now.Add(2 * time.Minute), now.Add(-time.Hour), "failed"},
		"slight clock offset": {now.Add(30 * time.Second), now.Add(-time.Hour), "verified"},
	}
	for name, tc := range cases {
		if got := heartbeatCheck(tc.last, tc.completed, now); got.State != tc.state {
			t.Fatal(name, got)
		}
	}
}

func TestAlertPoliciesCheckRequiresExactlyTheInstalledEnabledPolicies(t *testing.T) {
	recorded := []string{"projects/1/alertPolicies/b", "projects/1/alertPolicies/a"}
	policy := func(name string, enabled any) map[string]any {
		p := map[string]any{"name": name}
		if enabled != nil {
			p["enabled"] = enabled
		}
		return p
	}
	cases := map[string]struct {
		listed []map[string]any
		state  string
	}{
		"installed": {[]map[string]any{policy("projects/1/alertPolicies/a", true), policy("projects/1/alertPolicies/b", true)}, "verified"},
		"disabled":  {[]map[string]any{policy("projects/1/alertPolicies/a", true), policy("projects/1/alertPolicies/b", false)}, "failed"},
		"missing":   {[]map[string]any{policy("projects/1/alertPolicies/a", true)}, "failed"},
		"extra":     {[]map[string]any{policy("projects/1/alertPolicies/a", true), policy("projects/1/alertPolicies/b", true), policy("projects/1/alertPolicies/c", true)}, "failed"},
		"replaced":  {[]map[string]any{policy("projects/1/alertPolicies/a", true), policy("projects/1/alertPolicies/z", true)}, "failed"},
	}
	for name, tc := range cases {
		if got := alertPoliciesCheck(recorded, tc.listed); got.State != tc.state {
			t.Fatal(name, got)
		}
	}
	if got := alertPoliciesCheck(nil, nil); got.State != "failed" {
		t.Fatal("no recorded policies verified", got)
	}
}

func TestDeploymentVerificationStates(t *testing.T) {
	v := DeploymentVerification{DRCopy: DRCopyCheck{State: "verified"}, Heartbeat: VerifyCheck{State: "verified"}, Alerts: VerifyCheck{State: "verified"}}
	if !v.Verified() || v.Failed() {
		t.Fatal("all verified")
	}
	v.DRCopy.State = "pending"
	if v.Verified() || v.Failed() {
		t.Fatal("pending")
	}
	v.Alerts.State = "failed"
	if !v.Failed() {
		t.Fatal("failed")
	}
}
