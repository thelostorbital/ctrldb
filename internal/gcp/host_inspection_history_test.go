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
