// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// The report is synthetic; the fixture verifies only original local custody
// and later login/ownership boundaries, not live application-user discovery.
func originalRotationAccessFixture(t *testing.T) (*originalApplicationRotationHistory, control.DeploymentApproval, time.Time) {
	t.Helper()
	h, options, _ := rotationPreviewFixture(t)
	if _, err := h.source.originalBackupConfiguration(); err != nil {
		t.Fatal(err)
	}
	desired, err := host.RenderProvisionedAccess(h.configuration)
	if err != nil {
		t.Fatal(err)
	}
	report := rotationHostUserReport(h.grant, desired, h.receipt)
	now := report.ObservedAt
	p := desired.Profiles()[0]
	r := hostoperation.ApplicationRotationReview{Schema: "ApplicationRotationReviewV2", Account: options.Account, Environment: h.source.approval.Scope().Environment, OperationID: options.OperationID, ApplyOperationID: options.ApplyOperationID,
		ApplyCompletionSHA256: backupHash(h.source.files["deployment-storage-admission-"+options.ApplyOperationID+".deployment-terminal-result.json"]),
		EnrollmentSHA256:      backupHash(h.source.files["deployment-host-enrollment-"+options.ApplyOperationID+".receipt.json"]),
		Profile:               p.Name, ActiveUser: p.User, StandbyUser: p.StandbyUser, Secret: p.Secret, SecretMetadataSHA256: strings.Repeat("3", 64), ProtectionSHA256: strings.Repeat("4", 64), Observation: report, CreatedAt: now, ValidUntil: now.Add(options.ReviewValidity), Lifecycle: &options.Lifecycle}
	raw := growthSourceJSON(t, r)
	a, err := control.PrepareApplicationRotationApproval(raw, r.OperationID, r.Account, backupHash(raw), r.Environment, now)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := bindOriginalApplicationRotationHistory(h, a, now)
	if err != nil {
		t.Fatal("original rotation binding", err)
	}
	return bound, a, now
}

func TestOriginalRotationHistoryRequiresFullConsentAndExactOriginalCustody(t *testing.T) {
	h, a, now := originalRotationAccessFixture(t)
	s := h.application.source
	loaded, err := readOriginalApplicationRotationHistory(s.directory, a, now)
	if err != nil || !loaded.matches(a, now) || loaded.sourceSHA != h.sourceSHA {
		t.Fatal("history round trip", err)
	}
	if _, _, err := controlPlan(a); err == nil {
		t.Fatal("approval alone supplied original plan")
	}
	plan, when, err := controlPlanForOriginalRotation(a, h, now)
	if err != nil || !bytes.Equal(plan.JSON(), s.plan.JSON()) || !when(now).Equal(approvedAt(s.approval)) {
		t.Fatal("historical plan binding", err)
	}
	if h.matches(a, a.ValidUntil()) || h.matches(a, now.Add(-time.Nanosecond)) || h.matches(control.DeploymentApproval{}, now) {
		t.Fatal("approval time or identity escaped binding")
	}
	for _, fault := range []string{"completion", "enrollment", "account", "environment", "resources", "original user", "source map", "application digest", "review digest", "approval", "later slot"} {
		t.Run(fault, func(t *testing.T) {
			copy := *h
			application := *h.application
			copy.application = &application
			// Detach nested observations before deliberately changing them.
			copy.review = hostoperation.ApplicationRotationReview{}
			if json.Unmarshal(growthSourceJSON(t, h.review), &copy.review) != nil {
				t.Fatal("copy review")
			}
			switch fault {
			case "completion":
				copy.review.ApplyCompletionSHA256 = strings.Repeat("a", 64)
			case "enrollment":
				copy.review.EnrollmentSHA256 = strings.Repeat("b", 64)
			case "account":
				copy.review.Account = "foreign@example.invalid"
			case "environment":
				copy.review.Environment = "foreign-environment"
				copy.review.Secret = strings.Replace(copy.review.Secret, h.review.Environment, copy.review.Environment, 1)
			case "resources":
				copy.review.Observation.Resources.InstanceID = "9999"
			case "original user":
				copy.review.Observation.Pairs[0].OriginalA.UserID = strings.Repeat("b", 32)
			case "source map":
				copy.sourceSHA = strings.Repeat("d", 64)
			case "application digest":
				application.data = []byte("changed")
			case "review digest":
				copy.digest = strings.Repeat("e", 64)
			case "approval":
				copy.approval = control.DeploymentApproval{}
			case "later slot":
				copy.review.ActiveUser, copy.review.StandbyUser = copy.review.StandbyUser, copy.review.ActiveUser
				pair := &copy.review.Observation.Pairs[0]
				pair.A.State, pair.B.State = "authorizationLocked", "active"
			}
			approval := a
			if fault != "source map" && fault != "application digest" && fault != "review digest" && fault != "approval" {
				raw := growthSourceJSON(t, copy.review)
				approval, err = control.PrepareApplicationRotationApproval(raw, copy.review.OperationID, copy.review.Account, backupHash(raw), copy.review.Environment, now)
				if err != nil {
					t.Fatal("tampered review must reach original custody check", err)
				}
				copy.approval, copy.digest = approval, backupHash(raw)
			}
			if copy.matches(approval, now) {
				t.Fatal("foreign original custody accepted", fault)
			}
			if _, _, err := controlPlanForOriginalRotation(approval, &copy, now); err == nil {
				t.Fatal("foreign custody supplied control plan")
			}
		})
	}
	v1 := h.review
	v1.Schema, v1.Lifecycle, v1.ValidUntil = "ApplicationRotationReviewV1", nil, now.Add(10*time.Minute)
	raw := growthSourceJSON(t, v1)
	preparation, err := control.PrepareApplicationRotationPreparationApproval(raw, v1.OperationID, v1.Account, backupHash(raw), v1.Environment, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bindOriginalApplicationRotationHistory(h.application, preparation, now); err == nil {
		t.Fatal("preparation-only approval admitted lifecycle access")
	}
	for name := range s.files {
		if err := os.WriteFile(filepath.Join(s.directory.Path(), name), []byte(`{}`), 0600); err != nil {
			t.Fatal(err)
		}
		break
	}
	if h.matches(a, now) {
		t.Fatal("changed original file accepted")
	}
}
