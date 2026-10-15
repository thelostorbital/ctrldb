// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

func TestDeploymentDiskGrowthRejectsInvalidInputsBeforeProviderOrJournal(t *testing.T) {
	f := growthReviewFixture(t)
	proposal, err := assembleDiskGrowthReview(f.basis, f.operation, f.next, f.capacity, f.available, f.protection, f.monthly, f.now)
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := proposal.review.SHA256()
	a, err := control.PrepareDiskGrowthApproval(proposal.JSON(), f.operation, f.basis.source.inputs.Account, digest, proposal.review.Environment, f.now)
	if err != nil {
		t.Fatal(err)
	}
	c, _, _ := hostDiskReadFixture(t)
	priorTrace := processTrace
	calls := 0
	processTrace = func([]string, string) { calls++ }
	t.Cleanup(func() { processTrace = priorTrace })
	directory := f.basis.source.directory
	before, err := os.ReadDir(directory.Path())
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"nil client", "nil context", "cancelled", "missing version", "missing approval", "wrong workflow", "expired", "missing state", "missing monthly", "changed monthly", "missing increment", "changed increment"} {
		t.Run(fault, func(t *testing.T) {
			client := c
			now := f.now
			c.clock = func() time.Time { return now }
			ctx := context.Background()
			o := DeploymentDiskGrowthOptions{Approval: a, Directory: directory, CurrentForecast: proposal.cost.CurrentJSON(), IncrementForecast: proposal.cost.IncrementJSON(), Version: "test"}
			switch fault {
			case "nil client":
				client = nil
			case "nil context":
				ctx = nil
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "missing version":
				o.Version = ""
			case "missing approval":
				o.Approval = control.DeploymentApproval{}
			case "wrong workflow":
				o.Approval = f.basis.source.approval
			case "expired":
				now = a.ValidUntil()
			case "missing state":
				o.Directory = control.StateDirectory{}
			case "missing monthly":
				o.CurrentForecast = nil
			case "changed monthly":
				o.CurrentForecast = append(o.CurrentForecast, ' ')
			case "missing increment":
				o.IncrementForecast = nil
			case "changed increment":
				o.IncrementForecast = append(o.IncrementForecast, ' ')
			}
			result, err := client.GrowDeploymentDisk(ctx, o)
			if err == nil || result.Released || result.OperationID != "" || calls != 0 {
				t.Fatal("unsafe execution admission", err, calls)
			}
			after, err := os.ReadDir(directory.Path())
			if err != nil || len(after) != len(before) {
				t.Fatal("invalid input changed journal", err)
			}
		})
	}
}

func TestDeploymentDiskGrowthReopensOriginalConsentedStorage(t *testing.T) {
	f := growthReviewFixture(t)
	proposal, err := assembleDiskGrowthReview(f.basis, f.operation, f.next, f.capacity, f.available, f.protection, f.monthly, f.now)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := proposal.review.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	approval, err := control.PrepareDiskGrowthApproval(proposal.JSON(), f.operation, f.basis.source.inputs.Account, digest, proposal.review.Environment, f.now)
	if err != nil {
		t.Fatal(err)
	}
	c, _, _ := hostDiskReadFixture(t)
	c.clock = func() time.Time { return f.now }
	storage, err := openReleasedDeploymentStorage(c, approval, f.basis.source.directory)
	if err != nil {
		t.Fatal("complete historical growth fixture cannot reopen original control storage", err)
	}
	original, err := f.basis.source.originalInitialBucket("control")
	if err != nil || storage.original.original != original || storage.apply.Scope() != f.basis.source.approval.Scope() || storage.approval.Scope() != approval.Scope() {
		t.Fatal("reopened wrong historical storage", err)
	}
	if _, err = storage.journal.directory.ReadRecord("deployment-operation-"+f.operation+".review.json", control.MaxEnvelopeBytes); err != nil {
		t.Fatal("missing durable storage review", err)
	}
}
