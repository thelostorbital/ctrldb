// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"os"
	"testing"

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
