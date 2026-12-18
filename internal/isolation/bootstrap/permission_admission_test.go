// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
)

func TestStepPermissionAdmissionRequiresExactFreshCatalogue(t *testing.T) {
	plan, err := Compile(validCompileRequest(t))
	if err != nil {
		t.Fatal(err)
	}
	now := testNow.Add(10 * time.Minute)
	step := "t1-network"
	fresh := plan.PermissionEvidence()
	fresh.ObservedAt, fresh.ValidUntil = now.Add(-time.Minute), now.Add(4*time.Minute)
	fresh.Grants = nil
	for _, grant := range plan.PermissionEvidence().Grants {
		if grant.StepID == step {
			fresh.Grants = append(fresh.Grants, grant)
		}
	}
	refreshPermissionRevision(t, &fresh)
	if err := ValidateStepPermissionEvidence(plan, step, fresh, now); err != nil {
		t.Fatalf("new evidence rejected: %v", err)
	}
	for name, mutate := range map[string]func(*PermissionEvidence){
		"foreign account": func(e *PermissionEvidence) { e.Account = "foreign@example.invalid" },
		"foreign project": func(e *PermissionEvidence) { e.Project = "foreign-project" },
		"expired":         func(e *PermissionEvidence) { e.ObservedAt = now.Add(-5 * time.Minute); e.ValidUntil = now },
		"future":          func(e *PermissionEvidence) { e.ObservedAt = now.Add(time.Second) },
		"overlong": func(e *PermissionEvidence) {
			e.ValidUntil = e.ObservedAt.Add(observation.MaxEvidenceLifetime + time.Minute)
		},
		"missing":         func(e *PermissionEvidence) { e.Grants = e.Grants[1:] },
		"duplicate":       func(e *PermissionEvidence) { e.Grants = append(e.Grants, e.Grants[0]) },
		"denied":          func(e *PermissionEvidence) { e.Grants[0].Granted = false },
		"wrong resource":  func(e *PermissionEvidence) { e.Grants[0].ResourceName += "-foreign" },
		"wrong step":      func(e *PermissionEvidence) { e.Grants[0].StepID = "t2-subnet" },
		"wrong principal": func(e *PermissionEvidence) { e.Grants[0].Principal = "foreign@example.invalid" },
		"whole plan":      func(e *PermissionEvidence) { e.Grants = plan.PermissionEvidence().Grants },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := fresh
			candidate.Grants = append([]PermissionGrant(nil), fresh.Grants...)
			mutate(&candidate)
			refreshPermissionRevision(t, &candidate)
			if err := ValidateStepPermissionEvidence(plan, step, candidate, now); err == nil {
				t.Fatal("invalid admission accepted")
			}
		})
	}
	tampered := fresh
	tampered.Revision = repeatedHex("f")
	if err := ValidateStepPermissionEvidence(plan, step, tampered, now); err == nil {
		t.Fatal("bad revision accepted")
	}
	if err := ValidateStepPermissionEvidence(plan, "unknown", fresh, now); err == nil {
		t.Fatal("unknown step accepted")
	}
	if err := ValidateStepPermissionEvidence(CompiledPlan{}, step, fresh, now); err == nil {
		t.Fatal("zero plan accepted")
	}
}

func TestLegacyClaimDeadlineRejectsInvalidScopeAndTime(t *testing.T) {
	request := validCompileRequest(t)
	plan, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	step := plan.Intents()[0].StepID
	observed := plan.Binding().ObservedAt
	until := plan.Binding().ValidUntil
	claimed := plan.Plan().CreatedAt
	if _, err := ClaimEvidenceDeadline(plan, step, nil, observed, until, plan.Plan().ExpiresAt, claimed); err != nil {
		t.Fatal("valid legacy claim rejected", err)
	}
	for _, fault := range []string{"unknown step", "missing step", "zero claim time", "before plan", "zero observation", "future observation", "non-UTC claim"} {
		t.Run(fault, func(t *testing.T) {
			name, at, start := step, claimed, observed
			switch fault {
			case "unknown step":
				name = "unknown-step"
			case "missing step":
				name = ""
			case "zero claim time":
				at = time.Time{}
			case "before plan":
				at = claimed.Add(-time.Second)
			case "zero observation":
				start = time.Time{}
			case "future observation":
				start = claimed.Add(time.Second)
			case "non-UTC claim":
				at = claimed.In(time.FixedZone("foreign", 3600))
			}
			if _, err := ClaimEvidenceDeadline(plan, name, nil, start, until, plan.Plan().ExpiresAt, at); err == nil {
				t.Fatal("invalid legacy claim deadline admitted")
			}
		})
	}
}
