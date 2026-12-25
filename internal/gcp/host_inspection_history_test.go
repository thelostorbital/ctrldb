// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func hostInspectionHistoryFixture(t *testing.T) (*hostInspectionHistory, control.DeploymentApproval, time.Time) {
	t.Helper()
	f := growthReviewFixture(t)
	c := &ReadClient{clock: func() time.Time { return f.now }}
	o := OriginalHostInspectionAccessReviewOptions{Directory: f.basis.source.directory, Account: f.basis.source.inputs.Account, Project: f.basis.source.inputs.Project, ApplyOperationID: f.basis.source.approval.Scope().OperationID, OperationID: "op-aaaaaaaaaaaaaaaa"}
	preview, err := c.ReviewOriginalHostInspectionAccess(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	a, err := preview.PrepareApproval(o.OperationID, o.Account, backupHash(preview.JSON()), preview.history.review.Environment, f.now)
	if err != nil {
		t.Fatal(err)
	}
	return preview.history, a, f.now
}

func TestHostInspectionHistoryBindsLocalOriginalRecordsWithoutProvider(t *testing.T) {
	h, a, now := hostInspectionHistoryFixture(t)
	if !hostInspectionApprovalMatches(h, a, now) || hostInspectionApprovalMatches(h, control.DeploymentApproval{}, now) {
		t.Fatal("approval binding")
	}
	reloaded, err := readHostInspectionHistory(h.source.directory, a.PlanJSON(), now)
	if err != nil || reloaded.digest != h.digest || !reloaded.current(now) {
		t.Fatal("round trip", err)
	}
	preview := OriginalHostInspectionAccessReview{h, a.PlanJSON()}
	copy := preview.JSON()
	copy[0] = '!'
	if !bytes.Equal(preview.JSON(), a.PlanJSON()) {
		t.Fatal("aliased proposal")
	}
	if _, err := preview.PrepareApproval(h.review.OperationID, h.review.Account, strings.Repeat("0", 64), h.review.Environment, now); err == nil {
		t.Fatal("foreign digest")
	}
	for _, fault := range []string{"source", "enrollment", "session", "number", "instance", "service account", "apply approval", "deadline"} {
		t.Run(fault, func(t *testing.T) {
			r := h.review
			switch fault {
			case "source":
				r.SourceSHA256 = strings.Repeat("c", 64)
			case "enrollment":
				r.EnrollmentSHA256 = strings.Repeat("d", 64)
			case "session":
				r.SessionKeySHA256 = strings.Repeat("e", 64)
			case "number":
				r.ProjectNumber = "999999"
			case "instance":
				r.Instance.ID = "9999"
			case "service account":
				r.ServiceAccount = "other@example.invalid"
			case "apply approval":
				r.ApplyApprovalSHA256 = strings.Repeat("f", 64)
			case "deadline":
				r.ValidUntil = now
			}
			raw, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := readHostInspectionHistory(h.source.directory, raw, now); err == nil {
				t.Fatal("foreign history accepted")
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (&ReadClient{clock: func() time.Time { return now }}).ReviewOriginalHostInspectionAccess(ctx, OriginalHostInspectionAccessReviewOptions{}); err == nil {
		t.Fatal("canceled proposal")
	}
	if h.current(h.review.ValidUntil) || h.current(now.Add(-time.Second)) {
		t.Fatal("invalid proposal time")
	}
	// A real source-file change invalidates even an otherwise unchanged proposal.
	for name := range h.source.files {
		if err := os.WriteFile(filepath.Join(h.source.directory.Path(), name), []byte(`{}`), 0600); err != nil {
			t.Fatal(err)
		}
		break
	}
	if h.current(now) {
		t.Fatal("changed original record accepted")
	}
	if _, err := preview.PrepareApproval(h.review.OperationID, h.review.Account, h.digest, h.review.Environment, now); err == nil {
		t.Fatal("changed source approved")
	}
}

func TestApplicationRotationInspectionPurposeCannotAuthorizeVMPreparation(t *testing.T) {
	h, vm, now := hostInspectionHistoryFixture(t)
	c := &ReadClient{clock: func() time.Time { return now }, boundary: &processBoundary{}}
	proposal, err := c.ReviewOriginalApplicationRotationInspectionAccess(context.Background(), OriginalHostInspectionAccessReviewOptions{Directory: h.source.directory, Account: h.review.Account, Project: h.review.Project, ApplyOperationID: h.review.ApplyOperationID, OperationID: "op-eeeeeeeeeeeeeeee"})
	if err != nil {
		t.Fatal(err)
	}
	r, err := provision.ParseHostInspectionReview(proposal.JSON())
	if err != nil || r.Purpose != provision.HostInspectionApplicationRotationPurpose {
		t.Fatal(err)
	}
	a, err := proposal.PrepareApproval(r.OperationID, r.Account, backupHash(proposal.JSON()), r.Environment, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := control.ParseDeploymentApproval(a.JSON()); err != nil {
		t.Fatal("purpose approval roundtrip", err)
	}
	result, err := c.PrepareOriginalVMMaintenanceReview(context.Background(), OriginalVMMaintenancePreparationOptions{Directory: h.source.directory, InspectionApproval: a, OperationID: "op-ffffffffffffffff", RecoveryOperationID: "op-dddddddddddddddd", Action: "restart", Version: "test"})
	if err == nil || result.Released {
		t.Fatal("rotation purpose authorized VM inspection")
	}
	policy := hostoperation.ApplicationRotationLifecycle{RestartMode: "manual", WaitForRestartSeconds: 30, RetirementMode: "lock-now", HealthTimeoutSeconds: 30, HealthChecks: []hostoperation.ApplicationRotationHealthCheck{{Name: "app", URL: "https://app.example.invalid/health", Expect: 200}}}
	rotation, err := c.PrepareOriginalApplicationRotationReview(context.Background(), OriginalApplicationRotationPreparationOptions{Directory: h.source.directory, InspectionApproval: vm, OperationID: "op-ffffffffffffffff", Profile: "app", Lifecycle: policy, ReviewValidity: time.Hour, Version: "test"})
	if err == nil || rotation.Released {
		t.Fatal("VM purpose authorized rotation inspection")
	}
	for _, op := range []string{r.OperationID, h.review.OperationID} {
		if _, err := os.Lstat(filepath.Join(h.source.directory.Path(), "deployment-host-inspection-"+op+"-review.intent.json")); !os.IsNotExist(err) {
			t.Fatal("purpose mismatch created intent", err)
		}
	}
}
