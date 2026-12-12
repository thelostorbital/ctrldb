// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// teardownApprovalFixture reviews the teardown of the provisioning approval
// fixture an hour after it was approved.
func teardownApprovalFixture(t *testing.T) ([]byte, string, time.Time) {
	t.Helper()
	plan, apply, _ := deploymentApprovalFixture(t)
	scope := apply.Scope()
	at := apply.record.ApprovedAt.Add(time.Hour).UTC()
	review := provision.TeardownReview{
		Schema: "TeardownReviewV1", Class: "disposable", Account: scope.Account, Project: scope.Project, ProjectNumber: "123456789012",
		Environment: scope.Environment, ApplyOperationID: scope.OperationID, OperationID: "op-fedcba9876543210",
		ApplyApprovalSHA256: scope.EnvelopeSHA256, ApplyApprovedAt: apply.record.ApprovedAt.UTC(), ApplyPlan: plan.JSON(),
		CreatedAt: at, ValidUntil: at.Add(provision.TeardownReviewValidity),
		Resources: []provision.TeardownResource{{Kind: "compute-firewall-application", Step: "application-firewall", Name: "ctrldb-test-app", ID: "111"}},
		Retained:  []provision.TeardownRetained{{Name: "example-project-ctrldb-control", Reason: "permanent control storage"}},
	}
	raw, err := json.Marshal(review)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provision.ParseTeardownReview(raw); err != nil {
		t.Fatal(err)
	}
	digest, err := review.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	return raw, digest, at
}

func TestTeardownApprovalSealsReviewAndRefusesPlanUse(t *testing.T) {
	review, digest, at := teardownApprovalFixture(t)
	account, environment := reviewIdentity(t, review)
	a, err := PrepareTeardownApproval(review, "op-fedcba9876543210", account, digest, environment, at.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if a.WorkflowID() != domain.TeardownWorkflowID || !a.ValidAt(at.Add(2*time.Minute)) || a.ValidAt(at.Add(provision.TeardownReviewValidity)) {
		t.Fatal("teardown approval identity or lifetime")
	}
	if _, err := a.ReviewedPlan(); err == nil {
		t.Fatal("teardown approval exposed a provisioning plan")
	}
	if _, ok := a.StorageConsent(); ok || len(a.CostReviewJSON()) != 0 {
		t.Fatal("teardown approval carried cost or storage consent")
	}
	got, err := a.ReviewedTeardown()
	if err != nil || got.OperationID != "op-fedcba9876543210" || len(got.Resources) != 1 {
		t.Fatal("reviewed teardown", err)
	}
	scope := a.Scope()
	if scope.PlanSHA256 != digest || scope.OperationID != "op-fedcba9876543210" || scope.Environment != environment {
		t.Fatal("scope", scope)
	}
	parsed, err := ParseDeploymentApproval(a.JSON())
	if err != nil || !bytes.Equal(parsed.JSON(), a.JSON()) || parsed.WorkflowID() != domain.TeardownWorkflowID {
		t.Fatal("round trip", err)
	}
}

func TestTeardownApprovalRefusesMismatchedConsent(t *testing.T) {
	review, digest, at := teardownApprovalFixture(t)
	account, environment := reviewIdentity(t, review)
	cases := map[string]func() error{
		"wrong digest": func() error {
			_, err := PrepareTeardownApproval(review, "op-fedcba9876543210", account, strings.Repeat("0", 64), environment, at)
			return err
		},
		"wrong environment": func() error {
			_, err := PrepareTeardownApproval(review, "op-fedcba9876543210", account, digest, "production", at)
			return err
		},
		"wrong account": func() error {
			_, err := PrepareTeardownApproval(review, "op-fedcba9876543210", "other@example.com", digest, environment, at)
			return err
		},
		"wrong operation": func() error {
			_, err := PrepareTeardownApproval(review, "op-0123456789abcdef", account, digest, environment, at)
			return err
		},
		"expired review": func() error {
			_, err := PrepareTeardownApproval(review, "op-fedcba9876543210", account, digest, environment, at.Add(provision.TeardownReviewValidity))
			return err
		},
		"non-canonical review": func() error {
			_, err := PrepareTeardownApproval(append([]byte(" "), review...), "op-fedcba9876543210", account, digest, environment, at)
			return err
		},
	}
	for name, attempt := range cases {
		if attempt() == nil {
			t.Fatal(name)
		}
	}
	a, err := PrepareTeardownApproval(review, "op-fedcba9876543210", account, digest, environment, at)
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if json.Unmarshal(a.JSON(), &wire) != nil {
		t.Fatal("wire")
	}
	for name, mutate := range map[string]func(map[string]any){
		"provisioning workflow": func(w map[string]any) { w["workflowId"] = domain.ProvisioningWorkflowID },
		"cost consent":          func(w map[string]any) { w["costReviewSha256"] = strings.Repeat("a", 64) },
		"extended validity":     func(w map[string]any) { w["validUntil"] = at.Add(time.Hour).Format(time.RFC3339) },
	} {
		copied := map[string]any{}
		for k, v := range wire {
			copied[k] = v
		}
		mutate(copied)
		raw, _ := json.Marshal(copied)
		if _, err := ParseDeploymentApproval(raw); err == nil {
			t.Fatal(name, "accepted")
		}
	}
}

func reviewIdentity(t *testing.T, raw []byte) (string, string) {
	t.Helper()
	r, err := provision.ParseTeardownReview(raw)
	if err != nil {
		t.Fatal(err)
	}
	return r.Account, r.Environment
}
