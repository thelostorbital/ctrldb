// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostlock_test

import (
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hostlock"
	"strings"
	"testing"
	"time"
)

func TestHeldReviewMatchesOnlyExactFreshApprovedAcquisition(t *testing.T) {
	r, raw, at := heldFixture(t)
	held := parseHeld(t, raw, at)
	expected := hostlock.ReviewBinding{Account: r.Holder.Account, Project: r.Project, Environment: r.Environment, WorkflowID: r.WorkflowID, OperationID: r.OperationID, PlanID: r.PlanID, ReviewSHA256: r.PlanDocumentSHA256, ApprovalSHA256: r.EnvelopeSHA256, AcquisitionSHA256: held.AcquisitionSHA256(), AuthorizationValidUntil: *r.AuthorizationValidUntil}
	if !held.MatchesReview(expected, at) {
		t.Fatal("exact scope refused")
	}
	mutations := map[string]func(*hostlock.ReviewBinding){
		"account":     func(s *hostlock.ReviewBinding) { s.Account = "foreign@example.test" },
		"project":     func(s *hostlock.ReviewBinding) { s.Project = "foreign-project" },
		"environment": func(s *hostlock.ReviewBinding) { s.Environment = "foreign" },
		"workflow":    func(s *hostlock.ReviewBinding) { s.WorkflowID = "WF-VM-MAINTENANCE-01" },
		"operation":   func(s *hostlock.ReviewBinding) { s.OperationID = "op-0000000000000001" },
		"plan":        func(s *hostlock.ReviewBinding) { s.PlanID = "plan-0000000000000001" },
		"review":      func(s *hostlock.ReviewBinding) { s.ReviewSHA256 = strings.Repeat("f", 64) },
		"approval":    func(s *hostlock.ReviewBinding) { s.ApprovalSHA256 = strings.Repeat("f", 64) },
		"acquisition": func(s *hostlock.ReviewBinding) { s.AcquisitionSHA256 = strings.Repeat("f", 64) },
		"extended deadline": func(s *hostlock.ReviewBinding) {
			s.AuthorizationValidUntil = s.AuthorizationValidUntil.Add(time.Second)
		},
		"shortened deadline": func(s *hostlock.ReviewBinding) {
			s.AuthorizationValidUntil = s.AuthorizationValidUntil.Add(-time.Second)
		},
		"non UTC deadline": func(s *hostlock.ReviewBinding) {
			s.AuthorizationValidUntil = s.AuthorizationValidUntil.In(time.FixedZone("offset", 3600))
		},
		"zero": func(s *hostlock.ReviewBinding) { *s = hostlock.ReviewBinding{} },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			other := expected
			mutate(&other)
			if held.MatchesReview(other, at) {
				t.Fatal("foreign scope accepted")
			}
		})
	}
	for _, now := range []time.Time{time.Time{}, at.Add(-time.Nanosecond), held.ValidUntil()} {
		if held.MatchesReview(expected, now) {
			t.Fatal("invalid time accepted")
		}
	}
	if (hostlock.Held{}).MatchesReview(expected, at) {
		t.Fatal("zero lock accepted")
	}
	renewed, err := control.RenewLockRecordV2(r, at.Add(time.Minute), "v0.0.1-test")
	if err != nil {
		t.Fatal(err)
	}
	_, nextRaw, err := control.SealLockRecordV2(renewed)
	if err != nil {
		t.Fatal(err)
	}
	if !parseHeld(t, nextRaw, at.Add(time.Minute)).MatchesReview(expected, at.Add(time.Minute)) {
		t.Fatal("same acquisition renewal refused")
	}
	r.Holder.Impersonated = "impersonated@example.test"
	impersonated := parseHeld(t, unsafeHeldSeal(t, r), at)
	expected.AcquisitionSHA256 = impersonated.AcquisitionSHA256()
	if impersonated.MatchesReview(expected, at) {
		t.Fatal("impersonated owner accepted")
	}
}
