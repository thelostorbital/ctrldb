// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func costConsentFixture(a DeploymentApproval, at time.Time) []byte {
	var rows []string
	for _, name := range []string{"computeAndDisks", "storage", "backupCopy", "premiumInternet", "restoreCapacity", "protectionServices", "monitoring", "auditArchive", "networkLogs", "computeTransfer", "publicNAT"} {
		rows = append(rows, fmt.Sprintf(`{"Name":%q,"Micros":1,"ValidUntil":%q,"Receipt":{"planSha256":%q}}`, name, at.Add(30*time.Second).Format(time.RFC3339Nano), a.Scope().PlanSHA256))
	}
	return []byte(fmt.Sprintf(`{"Schema":"DeploymentCostEvidenceV1","PlanSHA256":%q,"ProjectNumber":"123456789","Currency":"USD","Seconds":2592000,"SubtotalMicros":11,"CompleteDeploymentEstimate":false,"ObservedAt":%q,"ValidUntil":%q,"Components":[%s]}`, a.Scope().PlanSHA256, at.Format(time.RFC3339Nano), at.Add(30*time.Second).Format(time.RFC3339Nano), strings.Join(rows, ",")))
}
func costConsentHash(raw []byte) string { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }

func TestReviewedProjectNumberSurvivesExpiryButRejectsUnsealedConsent(t *testing.T) {
	plan, original, clock := deploymentApprovalFixture(t)
	at := clock.Now()
	raw := costConsentFixture(original, at)
	a, err := PrepareDeploymentCostApproval(plan, original.Scope().OperationID, original.Scope().Account, original.Scope().Project, original.Scope().PlanSHA256, raw, costConsentHash(raw), at)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseDeploymentApproval(a.JSON())
	if err != nil {
		t.Fatal(err)
	}
	if parsed.ValidAt(parsed.ValidUntil()) {
		t.Fatal("expired approval became current authority")
	}
	if number, err := parsed.ReviewedProjectNumber(); err != nil || number != "123456789" {
		t.Fatal("historical reviewed identity unavailable", number, err)
	}
	for name, approval := range map[string]DeploymentApproval{"zero": {}, "no cost": original} {
		if number, err := approval.ReviewedProjectNumber(); err == nil || number != "" {
			t.Fatal("unreviewed identity accepted", name, number)
		}
	}
	changed := parsed
	changed.record.CostReview = bytes.ReplaceAll(changed.record.CostReview, []byte("123456789"), []byte("987654321"))
	if number, err := changed.ReviewedProjectNumber(); err == nil || number != "" {
		t.Fatal("mutated sealed identity accepted", number)
	}
}

func TestDeploymentCostConsentBindsExactReviewedAttachment(t *testing.T) {
	plan, original, clock := deploymentApprovalFixture(t)
	at := clock.Now()
	raw := costConsentFixture(original, at)
	a, err := PrepareDeploymentCostApproval(plan, original.Scope().OperationID, original.Scope().Account, original.Scope().Project, original.Scope().PlanSHA256, raw, costConsentHash(raw), at)
	if err != nil {
		t.Fatal(err)
	}
	if a.Scope().EnvelopeSHA256 == original.Scope().EnvelopeSHA256 || a.CostReviewSHA256() != costConsentHash(raw) || !bytes.Equal(a.CostReviewJSON(), raw) {
		t.Fatal("forecast not bound to consent")
	}
	if !a.ReviewedCostCurrentAt(at) || a.ReviewedCostCurrentAt(at.Add(30*time.Second)) || original.ReviewedCostCurrentAt(at) {
		t.Fatal("saved proposal window not checked")
	}
	parsed, err := ParseDeploymentApproval(a.JSON())
	if err != nil || !bytes.Equal(parsed.CostReviewJSON(), raw) || !parsed.ValidAt(at.Add(31*time.Second)) {
		t.Fatal("consent wrongly becomes pricing freshness authority", err)
	}
	detached := a.CostReviewJSON()
	detached[0] = 0
	if !a.ValidAt(at) || !bytes.Equal(a.CostReviewJSON(), raw) {
		t.Fatal("attachment aliases consent")
	}
	raw[0] = 0
	if !a.ValidAt(at) {
		t.Fatal("input aliases consent")
	}
	var wire deploymentApprovalRecord
	if json.Unmarshal(a.JSON(), &wire) != nil {
		t.Fatal("fixture")
	}
	wire.CostReview[0] = 0
	changed, _ := json.Marshal(wire)
	if _, err := ParseDeploymentApproval(changed); err == nil {
		t.Fatal("altered attachment imported")
	}
}

func TestDeploymentCostConsentRejectsUnreviewedOrInconsistentAttachment(t *testing.T) {
	plan, a, clock := deploymentApprovalFixture(t)
	at := clock.Now()
	original := costConsentFixture(a, at)
	faults := map[string]func([]byte) []byte{
		"wrong-plan": func(b []byte) []byte {
			return bytes.ReplaceAll(b, []byte(a.Scope().PlanSHA256), []byte(strings.Repeat("f", 64)))
		},
		"missing-component": func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"Name":"storage"`), []byte(`"Name":"unknown"`), 1)
		},
		"total": func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"SubtotalMicros":11`), []byte(`"SubtotalMicros":12`), 1)
		},
		"duration": func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"Seconds":2592000`), []byte(`"Seconds":3600`), 1)
		},
		"complete-claim": func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"CompleteDeploymentEstimate":false`), []byte(`"CompleteDeploymentEstimate":true`), 1)
		},
		"unknown": func(b []byte) []byte { return append([]byte(`{"extra":1,`), b[1:]...) },
		"duplicate": func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"Currency":"USD"`), []byte(`"Currency":"USD","Currency":"USD"`), 1)
		},
		"case-alias": func(b []byte) []byte { return bytes.Replace(b, []byte(`"Currency"`), []byte(`"currency"`), 1) },
		"null":       func(b []byte) []byte { return bytes.Replace(b, []byte(`"Micros":1`), []byte(`"Micros":null`), 1) },
	}
	for name, mutate := range faults {
		t.Run(name, func(t *testing.T) {
			raw := mutate(bytes.Clone(original))
			if _, err := PrepareDeploymentCostApproval(plan, a.Scope().OperationID, a.Scope().Account, a.Scope().Project, a.Scope().PlanSHA256, raw, costConsentHash(raw), at); err == nil {
				t.Fatal("invalid forecast consent accepted")
			}
		})
	}
	for _, tc := range []struct {
		raw  []byte
		hash string
		at   time.Time
	}{{nil, "", at}, {original, strings.Repeat("f", 64), at}, {original, costConsentHash(original), at.Add(30 * time.Second)}} {
		if _, err := PrepareDeploymentCostApproval(plan, a.Scope().OperationID, a.Scope().Account, a.Scope().Project, a.Scope().PlanSHA256, tc.raw, tc.hash, tc.at); err == nil {
			t.Fatal("missing, unapproved or expired forecast accepted")
		}
	}
	review, err := plan.Review(at)
	if err != nil {
		t.Fatal(err)
	}
	review.EnforceCostCeiling = true
	review.MonthlyCostCeilingMicros = 10
	if validateDeploymentCostConsent(original, costConsentHash(original), review, at) == nil {
		t.Fatal("over-ceiling estimate admitted")
	}
}

func TestCostBoundConsentAllowsReviewTimeWithoutRefreshingPlanEvidence(t *testing.T) {
	plan, original, clock := deploymentApprovalFixture(t)
	review, err := plan.Review(clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	at := review.EvidenceExpiresAt.Add(time.Second)
	if !at.Before(review.ExpiresAt) {
		t.Fatal("fixture has no separate review window")
	}
	raw := costConsentFixture(original, at)
	a, err := PrepareDeploymentCostApproval(plan, original.Scope().OperationID, original.Scope().Account, original.Scope().Project, original.Scope().PlanSHA256, raw, costConsentHash(raw), at)
	if err != nil || !a.ValidAt(at) || !a.ReviewedCostCurrentAt(at) || !a.ValidUntil().Equal(original.ValidUntil()) {
		t.Fatal("current forecast could not bind to fixed review window", err)
	}
	parsed, err := ParseDeploymentApproval(a.JSON())
	if err != nil || !bytes.Equal(parsed.PlanJSON(), original.PlanJSON()) {
		t.Fatal("original observations were rewritten", err)
	}
	if _, err := PrepareDeploymentApproval(plan, original.Scope().OperationID, original.Scope().Account, original.Scope().Project, original.Scope().PlanSHA256, at); err == nil {
		t.Fatal("no-cost consent freshness behavior changed")
	}
	if _, err := PrepareDeploymentCostApproval(plan, original.Scope().OperationID, original.Scope().Account, original.Scope().Project, original.Scope().PlanSHA256, raw, costConsentHash(raw), review.ExpiresAt); err == nil {
		t.Fatal("plan expiry extended")
	}
}
