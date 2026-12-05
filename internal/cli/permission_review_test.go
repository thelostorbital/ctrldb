// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestPermissionReviewDoesNotGrantDeferredOrCompensationRequirements(t *testing.T) {
	for _, initial := range []bool{false, true} {
		plan := fixtureCompiledPlan(t, initial)
		raw, err := plan.CanonicalJSON()
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "review.json")
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		result := runCLI(t, Providers{}, fixedNow, "test-harness", "show-plan", "--json", path)
		var packet Packet
		if result.code != ExitOK || json.Unmarshal([]byte(result.stdout), &packet) != nil || packet.ApprovalReady {
			t.Fatal("review unavailable or marked executable", result.stderr)
		}
		var deferred, compensated, projectCreate int
		for _, step := range packet.Steps {
			for _, requirement := range step.CompensationPermissions {
				compensated++
				if requirement.Decision != "requires-proof" {
					t.Fatal("compensation requirement displayed as a proven grant")
				}
			}
			for _, requirement := range step.Permissions {
				if requirement.Decision == "deferred" {
					deferred++
				}
				if step.ID == "k2c-control-create" {
					projectCreate++
					if requirement.ResourceID != "project" || requirement.Decision != "allow" {
						t.Fatal("initial project creation proof lost")
					}
				}
				if initial && requirement.ResourceID != "project" && requirement.Decision != "deferred" {
					t.Fatal("resource permission displayed as granted before target exists")
				}
			}
		}
		if compensated == 0 || (initial && (deferred == 0 || projectCreate == 0)) || (!initial && deferred != 0) {
			t.Fatal("fixture did not cover required permission classes")
		}
	}
}
