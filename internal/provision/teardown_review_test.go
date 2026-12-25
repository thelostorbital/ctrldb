// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// TeardownReviewFixture binds a review to a real compiled plan approved at its
// creation instant; the teardown itself happens an hour later.
func teardownReviewFixture(t *testing.T) TeardownReview {
	t.Helper()
	plan, _ := backupStoragePlanFixture(t, nil)
	var wire struct {
		CreatedAt time.Time `json:"createdAt"`
	}
	if json.Unmarshal(plan.JSON(), &wire) != nil {
		t.Fatal("plan")
	}
	review, err := plan.Review(wire.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	at := wire.CreatedAt.Add(time.Hour).UTC()
	return TeardownReview{
		Schema: "TeardownReviewV1", Class: "disposable", Account: review.Account, Project: review.Project, ProjectNumber: "123456789012",
		Environment: review.Environment, ApplyOperationID: "op-0123456789abcdef", OperationID: "op-fedcba9876543210",
		ApplyApprovalSHA256: strings.Repeat("c", 64), ApplyApprovedAt: wire.CreatedAt.UTC(), ApplyPlan: plan.JSON(),
		CreatedAt: at, ValidUntil: at.Add(TeardownReviewValidity),
		Resources: []TeardownResource{
			{Kind: "compute-firewall-application", Step: "application-firewall", Name: "ctrldb-test-app", ID: "111"},
			{Kind: "compute-instance", Step: "instance", Name: "ctrldb-test", ID: "222", Location: "asia-south1-a", Created: "2026-10-07T02:00:00Z"},
			{Kind: "compute-network", Step: "network", Name: "ctrldb-test-vpc", ID: "333"},
		},
		Retained: []TeardownRetained{{Name: "example-project-ctrldb-control", Reason: "permanent control storage"}},
	}
}

func TestTeardownReviewRoundTripsCanonicalOrderedInventory(t *testing.T) {
	r := teardownReviewFixture(t)
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseTeardownReview(raw)
	if err != nil {
		t.Fatal(err)
	}
	plan, at, err := parsed.ApplyPlanAt()
	if err != nil || !at.Equal(r.ApplyApprovedAt) || string(plan.JSON()) != string(r.ApplyPlan) {
		t.Fatal("apply plan binding", err)
	}
	sum, err := parsed.SHA256()
	if err != nil || len(sum) != 64 || !parsed.ValidAt(r.CreatedAt) || parsed.ValidAt(r.ValidUntil) || parsed.ValidAt(r.CreatedAt.Add(-time.Second)) {
		t.Fatal("review identity or validity")
	}
}

func TestTeardownReviewRefusesUnsupportedOrUnsafeInventories(t *testing.T) {
	cases := map[string]func(*TeardownReview){
		"production class":     func(r *TeardownReview) { r.Class = "production" },
		"same operation":       func(r *TeardownReview) { r.OperationID = r.ApplyOperationID },
		"long validity":        func(r *TeardownReview) { r.ValidUntil = r.CreatedAt.Add(TeardownReviewValidity + time.Second) },
		"empty inventory":      func(r *TeardownReview) { r.Resources = nil },
		"nil retained":         func(r *TeardownReview) { r.Retained = nil },
		"unsupported kind":     func(r *TeardownReview) { r.Resources[1].Kind = "control-bucket" },
		"dependency order":     func(r *TeardownReview) { r.Resources[0], r.Resources[2] = r.Resources[2], r.Resources[0] },
		"missing identity":     func(r *TeardownReview) { r.Resources[1].ID = "" },
		"missing zone":         func(r *TeardownReview) { r.Resources[1].Location = "" },
		"global with location": func(r *TeardownReview) { r.Resources[2].Location = "asia-south1" },
		"duplicate":            func(r *TeardownReview) { r.Resources[2] = r.Resources[1] },
		"bad project number":   func(r *TeardownReview) { r.ProjectNumber = "example" },
		"incomplete retention": func(r *TeardownReview) { r.Retained[0].Reason = "" },
		"foreign environment":  func(r *TeardownReview) { r.Environment = "production" },
		"plan not yet approved": func(r *TeardownReview) {
			r.ApplyApprovedAt = r.ApplyApprovedAt.Add(-24 * time.Hour)
		},
		"approval after teardown": func(r *TeardownReview) { r.ApplyApprovedAt = r.CreatedAt },
		"missing apply digest":    func(r *TeardownReview) { r.ApplyApprovalSHA256 = "" },
		"tampered plan": func(r *TeardownReview) {
			r.ApplyPlan = []byte(strings.Replace(string(r.ApplyPlan), `"ProvisioningPlanV2"`, `"ProvisioningPlanV3"`, 1))
		},
	}
	for name, mutate := range cases {
		r := teardownReviewFixture(t)
		mutate(&r)
		raw, _ := json.Marshal(r)
		if _, err := ParseTeardownReview(raw); !errors.Is(err, ErrPlanRejected) {
			t.Fatal(name, err)
		}
	}
	raw, _ := json.Marshal(teardownReviewFixture(t))
	for name, tampered := range map[string][]byte{
		"whitespace":    append([]byte(" "), raw...),
		"unknown field": []byte(strings.Replace(string(raw), `"schema"`, `"extra":1,"schema"`, 1)),
		"trailing":      append(append([]byte(nil), raw...), []byte(`{}`)...),
	} {
		if _, err := ParseTeardownReview(tampered); err == nil {
			t.Fatal(name)
		}
	}
}

func TestTeardownProtectionReviewBindsMatchingDeletion(t *testing.T) {
	for _, change := range []string{"", "missing-delete", "changed-id", "changed-created", "changed-zone", "changed-name", "reordered"} {
		t.Run(change, func(t *testing.T) {
			r := teardownReviewFixture(t)
			vm := r.Resources[1]
			protection := vm
			protection.Kind, protection.Step = "compute-instance-protection", "instance-protection"
			r.Resources = []TeardownResource{protection, vm}
			switch change {
			case "missing-delete":
				r.Resources = r.Resources[:1]
			case "changed-id":
				r.Resources[1].ID = "333"
			case "changed-created":
				r.Resources[1].Created = "2026-10-08T00:00:00Z"
			case "changed-zone":
				r.Resources[1].Location = "asia-south1-b"
			case "changed-name":
				r.Resources[1].Name = "other"
			case "reordered":
				r.Resources[0], r.Resources[1] = r.Resources[1], r.Resources[0]
			}
			raw, _ := json.Marshal(r)
			_, err := ParseTeardownReview(raw)
			if (err == nil) != (change == "") {
				t.Fatal(change, err)
			}
		})
	}
}
