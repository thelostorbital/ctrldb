// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"os"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func TestReleasedStorageBindsOnlyTheReviewedGrowthSource(t *testing.T) {
	raw, err := os.ReadFile("../control/testdata/disk-growth-review.json")
	if err != nil {
		t.Fatal(err)
	}
	review, err := provision.ParseDiskGrowthReview(raw)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := review.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	approval, err := control.PrepareDiskGrowthApproval(raw, review.OperationID, review.Account, hash, review.Environment, review.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := releasedOperationBinding(approval)
	if err != nil || binding.ApplyOperationID != review.ApplyOperationID || binding.ApplyApprovalSHA256 != review.ApplyApprovalSHA256 || binding.ProjectNumber != review.ProjectNumber || !bytes.Equal(binding.ApplyPlan, review.ApplyPlan) {
		t.Fatal("growth source binding", err)
	}
	binding.ApplyPlan[0] = '!'
	if again, err := releasedOperationBinding(approval); err != nil || !bytes.Equal(again.ApplyPlan, review.ApplyPlan) {
		t.Fatal("binding aliases sealed review", err)
	}
	if _, err := releasedOperationBinding(control.DeploymentApproval{}); err == nil {
		t.Fatal("missing approval admitted")
	}
	// The binding is only an input to the original creation/release checks. It
	// must not make missing provider state or missing original records usable.
	if _, err := openReleasedDeploymentStorage(nil, approval, control.StateDirectory{}); err == nil {
		t.Fatal("binding bypassed original storage custody")
	}
}

func TestControlPlanUsesOriginalApprovalTimeForPostReleaseWorkflows(t *testing.T) {
	for _, kind := range []string{"restore", "disk-growth"} {
		t.Run(kind, func(t *testing.T) {
			raw, err := os.ReadFile("../control/testdata/" + kind + "-review.json")
			if err != nil {
				t.Fatal(err)
			}
			var approval control.DeploymentApproval
			var original []byte
			var approved, created time.Time
			if kind == "restore" {
				review, e := provision.ParseRestoreReview(raw)
				if e != nil {
					t.Fatal(e)
				}
				digest, e := review.SHA256()
				if e != nil {
					t.Fatal(e)
				}
				approval, err = control.PrepareRestoreApproval(raw, review.OperationID, review.Account, digest, review.Environment, review.CreatedAt)
				original, approved, created = review.ApplyPlan, review.ApplyApprovedAt, review.CreatedAt
			} else {
				review, e := provision.ParseDiskGrowthReview(raw)
				if e != nil {
					t.Fatal(e)
				}
				digest, e := review.SHA256()
				if e != nil {
					t.Fatal(e)
				}
				approval, err = control.PrepareDiskGrowthApproval(raw, review.OperationID, review.Account, digest, review.Environment, review.CreatedAt)
				original, approved, created = review.ApplyPlan, review.ApplyApprovedAt, review.CreatedAt
			}
			if err != nil {
				t.Fatal(err)
			}
			plan, when, err := controlPlan(approval)
			if err != nil || when == nil || !bytes.Equal(plan.JSON(), original) || when(created) != approved || when(created.Add(time.Hour)) != approved {
				t.Fatal("post-release operation lost historical plan binding", err)
			}
			if current, e := plan.Review(when(created)); e != nil || current.Validity != "current" {
				t.Fatal("historical plan cannot derive original storage", e)
			}
			if future, e := plan.Review(created.Add(24 * time.Hour)); e == nil && future.Validity == "current" {
				t.Fatal("fixture did not exercise an expired apply plan")
			}
		})
	}
	if _, when, err := controlPlan(control.DeploymentApproval{}); err == nil || when != nil {
		t.Fatal("missing approval accepted")
	}
}
