// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func growthApprovalFixture(t *testing.T) (DeploymentApproval, provision.DiskGrowthReview) {
	t.Helper()
	raw, err := os.ReadFile("testdata/disk-growth-review.json")
	if err != nil {
		t.Fatal(err)
	}
	r, err := provision.ParseDiskGrowthReview(raw)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := r.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	a, err := PrepareDiskGrowthApproval(raw, r.OperationID, r.Account, hash, r.Environment, r.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	return a, r
}

func TestDiskGrowthApprovalBindsExactConsentAndDetachesReview(t *testing.T) {
	a, r := growthApprovalFixture(t)
	parsed, err := ParseDeploymentApproval(a.JSON())
	if err != nil {
		t.Fatal(err)
	}
	if parsed.WorkflowID() != domain.DiskGrowthWorkflowID || !parsed.ValidAt(r.CreatedAt) || parsed.ValidAt(r.ValidUntil) || parsed.ValidAt(r.CreatedAt.Add(-time.Second)) {
		t.Fatal("approval lifetime or workflow")
	}
	review, err := parsed.ReviewedDiskGrowth()
	if err != nil {
		t.Fatal(err)
	}
	review.ApplyPlan[0] = '!'
	if _, err := parsed.ReviewedDiskGrowth(); err != nil {
		t.Fatal("returned review mutated approval", err)
	}
	if _, err := parsed.ReviewedPlan(); err == nil {
		t.Fatal("growth authorizes provisioning")
	}
	if _, err := parsed.ReviewedRestore(); err == nil {
		t.Fatal("growth authorizes restore")
	}
	if _, err := parsed.ReviewedTeardown(); err == nil {
		t.Fatal("growth authorizes teardown")
	}
	hash, _ := r.SHA256()
	for name, args := range map[string][]string{
		"hash":        {r.OperationID, r.Account, strings.Repeat("0", 64), r.Environment},
		"operation":   {"op-ffffffffffffffff", r.Account, hash, r.Environment},
		"account":     {r.OperationID, "other@example.invalid", hash, r.Environment},
		"environment": {r.OperationID, r.Account, hash, "other"},
	} {
		if _, err := PrepareDiskGrowthApproval(a.PlanJSON(), args[0], args[1], args[2], args[3], r.CreatedAt); err == nil {
			t.Fatal("foreign consent admitted", name)
		}
	}
	for _, at := range []time.Time{r.CreatedAt.Add(-time.Second), r.ValidUntil} {
		if _, err := PrepareDiskGrowthApproval(a.PlanJSON(), r.OperationID, r.Account, hash, r.Environment, at); err == nil {
			t.Fatal("stale consent admitted")
		}
	}
	for _, fault := range []string{"workflow", "deadline", "cost", "storage", "plan", "steps"} {
		v := a.record
		switch fault {
		case "workflow":
			v.WorkflowID = domain.ProvisioningWorkflowID
		case "deadline":
			v.ValidUntil = v.ValidUntil.Add(time.Second)
		case "cost":
			v.CostReview = []byte(`{}`)
		case "storage":
			v.StorageConsent = &DeploymentStorageConsent{}
		case "plan":
			v.Plan = bytes.Replace(v.Plan, []byte(`"newSizeGiB":200`), []byte(`"newSizeGiB":201`), 1)
		case "steps":
			v.StepsSHA256 = strings.Repeat("f", 64)
		}
		raw, _ := json.Marshal(v)
		if _, err := ParseDeploymentApproval(raw); err == nil {
			t.Fatal("tampered approval accepted", fault)
		}
	}
	for _, raw := range [][]byte{append([]byte(" "), a.JSON()...), bytes.Replace(a.JSON(), []byte(`"workflowId":`), []byte(`"unknown":null,"workflowId":`), 1), bytes.Replace(a.JSON(), []byte(`"schema":"DeploymentApprovalV1"`), []byte(`"schema":"DeploymentApprovalV1","schema":"DeploymentApprovalV1"`), 1)} {
		if _, err := ParseDeploymentApproval(raw); err == nil {
			t.Fatal("ambiguous approval accepted")
		}
	}
}

func TestDiskGrowthStageRequiresLiveMatchingOwner(t *testing.T) {
	for _, fault := range []string{"none", "foreign approval", "no owner", "canceled", "expired", "deadline", "lost", "stopped", "expires during work"} {
		t.Run(fault, func(t *testing.T) {
			a, r := growthApprovalFixture(t)
			clock := &coordinatorClock{now: r.CreatedAt.Add(time.Second)}
			store, err := NewEnvironmentLockStore(NewMemoryControlStoreWithClock(clock.Now), r.Environment)
			if err != nil {
				t.Fatal(err)
			}
			holder := fixtureHolderV2()
			holder.Account = r.Account
			ticker := &controllableTicker{ticks: make(chan time.Time), stopped: make(chan struct{})}
			manager, err := acquireApprovedDeploymentOwnership(DeploymentAcquisitionOptions{Context: context.Background(), Approval: a, Holder: holder, Directory: fixtureStateDirectory(t), Store: store, Revalidator: &deploymentAdmissionProbe{clock: clock}, CLIVersion: "v0.0.0-test"}, clock.Now, ticker)
			if err != nil {
				t.Fatal(err)
			}
			defer stopDeploymentManager(t, manager)
			owner, err := bindDeploymentOwnership(context.Background(), manager, a.Scope(), clock.Now)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			until := clock.Now().Add(30 * time.Second)
			switch fault {
			case "foreign approval":
				r.OperationID = "op-ffffffffffffffff"
				raw, marshalErr := json.Marshal(r)
				digest, hashErr := r.SHA256()
				if marshalErr != nil || hashErr != nil {
					t.Fatal("foreign approval fixture")
				}
				a, err = PrepareDiskGrowthApproval(raw, r.OperationID, r.Account, digest, r.Environment, r.CreatedAt)
				if err != nil {
					t.Fatal(err)
				}
			case "no owner":
				owner = nil
			case "canceled":
				cancel()
			case "expired":
				clock.Advance(provision.DiskGrowthReviewValidity)
			case "deadline":
				until = a.ValidUntil().Add(time.Second)
			case "lost":
				owner.mu.Lock()
				owner.lost = true
				owner.mu.Unlock()
			case "stopped":
				stopDeploymentManager(t, manager)
			}
			called := false
			evidence, err := DuringDiskGrowthStage(ctx, owner, a, until, func(context.Context) error {
				called = true
				if fault == "expires during work" {
					clock.Advance(provision.DiskGrowthReviewValidity)
				}
				return nil
			})
			if fault == "none" {
				if err != nil || !called || !evidence.FreshAt(clock.Now()) {
					t.Fatal("valid owner refused", err)
				}
				return
			}
			if err == nil || evidence.SHA256() != "" || (fault != "expires during work" && called) {
				t.Fatal("unsafe work admitted", err, called)
			}
		})
	}
}
