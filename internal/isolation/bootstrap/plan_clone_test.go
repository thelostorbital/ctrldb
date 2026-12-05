// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/redact"
)

func copyFixture() domain.Plan {
	when := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	ceiling := 12.5
	return domain.Plan{
		EnvironmentClass: domain.EnvironmentDisposable, Identity: domain.DefaultIdentityPlan(), Exposure: domain.ExposureNone,
		Intent:        &domain.PlanIntent{ValidUntil: when, WindowStart: when},
		Resources:     []domain.PlanResource{{Name: "original"}},
		Preconditions: []domain.PlanPrecondition{{ID: "original", Detail: redact.Sanitize("original")}},
		Permissions:   []domain.PlanPermission{{Identity: domain.IdentityHuman, Resource: domain.PlanResource{Name: "original"}}},
		Steps:         []domain.PlanStep{{ExecutingIdentity: domain.IdentityHuman, ID: "original", Targets: []domain.PlanResource{{Name: "original"}}}},
		Cost: domain.PlanCost{
			Items: []domain.PlanCostItem{{Resource: "original"}}, Incremental: &domain.PlanCostIncremental{AmountUSD: 1},
			Assumptions: []redact.Text{redact.Sanitize("original")}, Unpriced: []string{"original"},
			Budget: domain.PlanCostBudget{CeilingUSD: &ceiling},
		},
		ExposureControls: &domain.PlanExposureControls{
			Profile: domain.ExposureProfileACC01, Targets: []domain.PlanResource{{Name: "original"}},
			Sources: []domain.PlanExposureSource{{Value: "original"}}, Ports: []domain.PlanExposurePort{{Number: 27017}},
			ExpiresAt: &when, ReviewAt: &when,
		},
		Protection:   []redact.Text{redact.Sanitize("original")},
		Rollback:     domain.PlanRollback{Assets: []domain.PlanRecoveryAsset{{EvidenceRef: "original", Protects: []domain.PlanResource{{Name: "original"}}, RestoreTo: &when}}},
		Verification: []redact.Text{redact.Sanitize("original")},
	}
}
func TestPlanCopyPreservesBytesAndDetachesEveryMutableReviewField(t *testing.T) {
	mutations := map[string]func(*domain.Plan){
		"intent":           func(p *domain.Plan) { p.Intent.ValidUntil = p.Intent.ValidUntil.Add(time.Hour) },
		"resource":         func(p *domain.Plan) { p.Resources[0].Name = "changed" },
		"precondition":     func(p *domain.Plan) { p.Preconditions[0].Detail = redact.Sanitize("changed") },
		"permission":       func(p *domain.Plan) { p.Permissions[0].Resource.Name = "changed" },
		"step":             func(p *domain.Plan) { p.Steps[0].ID = "changed" },
		"step target":      func(p *domain.Plan) { p.Steps[0].Targets[0].Name = "changed" },
		"cost item":        func(p *domain.Plan) { p.Cost.Items[0].Resource = "changed" },
		"incremental cost": func(p *domain.Plan) { p.Cost.Incremental.AmountUSD = 99 },
		"cost assumption":  func(p *domain.Plan) { p.Cost.Assumptions[0] = redact.Sanitize("changed") },
		"unpriced cost":    func(p *domain.Plan) { p.Cost.Unpriced[0] = "changed" },
		"budget":           func(p *domain.Plan) { *p.Cost.Budget.CeilingUSD = 99 },
		"exposure":         func(p *domain.Plan) { p.ExposureControls.Profile = domain.ExposureProfileACC08 },
		"exposure target":  func(p *domain.Plan) { p.ExposureControls.Targets[0].Name = "changed" },
		"exposure source":  func(p *domain.Plan) { p.ExposureControls.Sources[0].Value = "changed" },
		"exposure port":    func(p *domain.Plan) { p.ExposureControls.Ports[0].Number = 12345 },
		"exposure expiry":  func(p *domain.Plan) { *p.ExposureControls.ExpiresAt = p.ExposureControls.ExpiresAt.Add(time.Hour) },
		"exposure review":  func(p *domain.Plan) { *p.ExposureControls.ReviewAt = p.ExposureControls.ReviewAt.Add(time.Hour) },
		"protection":       func(p *domain.Plan) { p.Protection[0] = redact.Sanitize("changed") },
		"rollback asset":   func(p *domain.Plan) { p.Rollback.Assets[0].EvidenceRef = "changed" },
		"rollback target":  func(p *domain.Plan) { p.Rollback.Assets[0].Protects[0].Name = "changed" },
		"restore time":     func(p *domain.Plan) { *p.Rollback.Assets[0].RestoreTo = p.Rollback.Assets[0].RestoreTo.Add(time.Hour) },
		"verification":     func(p *domain.Plan) { p.Verification[0] = redact.Sanitize("changed") },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			original := copyFixture()
			before, err := json.Marshal(original)
			if err != nil {
				t.Fatal(err)
			}
			detached := clonePlan(original)
			copied, err := json.Marshal(detached)
			if err != nil || !bytes.Equal(before, copied) {
				t.Fatal("copy changed canonical review bytes")
			}
			mutate(&detached)
			after, err := json.Marshal(original)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("caller changed sealed review value")
			}
			changed, err := json.Marshal(detached)
			if err != nil || bytes.Equal(before, changed) {
				t.Fatal("mutation did not exercise detached value")
			}
		})
	}
}
func TestPlanCopyPreservesNilAndEmptyCollections(t *testing.T) {
	for _, original := range []domain.Plan{{EnvironmentClass: domain.EnvironmentDisposable, Identity: domain.DefaultIdentityPlan(), Exposure: domain.ExposureNone}, {EnvironmentClass: domain.EnvironmentDisposable, Identity: domain.DefaultIdentityPlan(), Exposure: domain.ExposureNone, Resources: []domain.PlanResource{}, Steps: []domain.PlanStep{{ExecutingIdentity: domain.IdentityHuman, Targets: []domain.PlanResource{}}}, Verification: []redact.Text{}}} {
		before, err := json.Marshal(original)
		if err != nil {
			t.Fatal(err)
		}
		after, err := json.Marshal(clonePlan(original))
		if err != nil || !bytes.Equal(before, after) {
			t.Fatal("copy normalized nil or empty review fields")
		}
	}
}
func BenchmarkPlanCopy(b *testing.B) {
	plan := copyFixture()
	b.ReportAllocs()
	for b.Loop() {
		_ = clonePlan(plan)
	}
}
