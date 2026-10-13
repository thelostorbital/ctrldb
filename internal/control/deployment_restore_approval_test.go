// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func restoreApprovalFixture(t *testing.T) ([]byte, provision.RestoreReview, string) {
	t.Helper()
	raw, err := os.ReadFile("testdata/restore-review.json")
	if err != nil {
		t.Fatal(err)
	}
	review, err := provision.ParseRestoreReview(raw)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := review.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	return raw, review, digest
}

func TestRestoreApprovalBindsTheTypedReviewAndRoundTrips(t *testing.T) {
	raw, review, digest := restoreApprovalFixture(t)
	at := review.CreatedAt.Add(time.Minute)
	approval, err := PrepareRestoreApproval(raw, review.OperationID, review.Account, digest, review.Environment, at)
	if err != nil {
		t.Fatal(err)
	}
	if approval.WorkflowID() != domain.RestoreWorkflowID || !approval.ValidAt(at) || approval.ValidAt(review.ValidUntil) || !approval.ValidUntil().Equal(review.ValidUntil) {
		t.Fatal("restore approval scope", approval.WorkflowID())
	}
	parsed, err := ParseDeploymentApproval(approval.JSON())
	if err != nil {
		t.Fatal(err)
	}
	reviewed, err := parsed.ReviewedRestore()
	if err != nil || reviewed.OperationID != review.OperationID || reviewed.Backup != review.Backup {
		t.Fatal("reviewed restore lost", err)
	}
	if _, err := parsed.ReviewedTeardown(); err == nil {
		t.Fatal("restore approval read as a teardown")
	}
	if _, err := parsed.ReviewedPlan(); err == nil {
		t.Fatal("restore approval read as a deployment plan")
	}
	for name, typed := range map[string][]string{
		"wrong digest":      {review.OperationID, review.Account, "0" + digest[1:], review.Environment},
		"wrong environment": {review.OperationID, review.Account, digest, review.Environment + "x"},
		"wrong operation":   {"op-ffffffffffffffff", review.Account, digest, review.Environment},
		"wrong account":     {review.OperationID, "other@example.invalid", digest, review.Environment},
	} {
		if _, err := PrepareRestoreApproval(raw, typed[0], typed[1], typed[2], typed[3], at); err == nil {
			t.Fatal("mismatched confirmation accepted", name)
		}
	}
	for _, late := range []time.Time{review.CreatedAt.Add(-time.Second), review.ValidUntil} {
		if _, err := PrepareRestoreApproval(raw, review.OperationID, review.Account, digest, review.Environment, late); err == nil {
			t.Fatal("restore approved outside its review validity", late)
		}
	}
}

func TestRestoreHostStageRequiresTheRestoreOwner(t *testing.T) {
	raw, review, digest := restoreApprovalFixture(t)
	restore, err := PrepareRestoreApproval(raw, review.OperationID, review.Account, digest, review.Environment, review.CreatedAt.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	o, _, clock := deploymentOptions(t)
	manager, err := acquireDeploymentOwnership(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopDeploymentManager(t, manager) })
	owner, err := bindDeploymentOwnership(context.Background(), manager, deploymentScope(o.Record), clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	called := false
	work := func(context.Context) error { called = true; return nil }
	until := clock.Now().Add(time.Minute)
	// An approval without a reviewed restore is refused, and the restore
	// approval belongs to another operation than this owner.
	for name, approval := range map[string]DeploymentApproval{"no reviewed restore": {}, "foreign restore": restore} {
		if _, err := DuringRestoreHostStage(context.Background(), owner, approval, until, work); err == nil || called {
			t.Fatal("restore host stage admitted", name)
		}
	}
	if _, err := DuringRestoreHostStage(context.Background(), nil, restore, until, work); err == nil || called {
		t.Fatal("restore host stage admitted without an owner")
	}
}
