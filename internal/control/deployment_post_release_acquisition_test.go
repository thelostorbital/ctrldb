// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"
)

func postReleaseApprovalFixture(t *testing.T, kind string) DeploymentApproval {
	t.Helper()
	if kind == "restore" {
		raw, r, hash := restoreApprovalFixture(t)
		a, err := PrepareRestoreApproval(raw, r.OperationID, r.Account, hash, r.Environment, r.CreatedAt)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	raw, hash, at := teardownApprovalFixture(t)
	account, environment := reviewIdentity(t, raw)
	a, err := PrepareTeardownApproval(raw, "op-fedcba9876543210", account, hash, environment, at)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestPostReleaseApprovalAcquiresCanonicalDeploymentLock(t *testing.T) {
	for _, kind := range []string{"restore", "teardown"} {
		t.Run(kind, func(t *testing.T) {
			a := postReleaseApprovalFixture(t, kind)
			clock := &coordinatorClock{now: a.record.ApprovedAt.Add(time.Second)}
			store, err := NewEnvironmentLockStore(NewMemoryControlStoreWithClock(clock.Now), a.Scope().Environment)
			if err != nil {
				t.Fatal(err)
			}
			holder := fixtureHolderV2()
			holder.Account = a.Scope().Account
			options := DeploymentAcquisitionOptions{Context: context.Background(), Approval: a, Holder: holder, Directory: fixtureStateDirectory(t), Store: store, Revalidator: &deploymentAdmissionProbe{clock: clock}, CLIVersion: "v0.0.0-test"}
			ticker := &controllableTicker{ticks: make(chan time.Time), stopped: make(chan struct{})}
			manager, err := acquireApprovedDeploymentOwnership(options, clock.Now, ticker)
			if err != nil {
				t.Fatal(err)
			}
			defer stopDeploymentManager(t, manager)
			held, _, _, err := manager.Snapshot(context.Background())
			if err != nil || held.Record.WorkflowID != a.WorkflowID() || held.Record.PlanID != a.record.PlanID || !planIDPattern.MatchString(held.Record.PlanID) {
				t.Fatal("post-release lock lineage", err)
			}
			if _, err := bindDeploymentOwnership(context.Background(), manager, a.Scope(), clock.Now); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestLegacyPostReleaseApprovalRemainsHistoricalWithoutAcquisition(t *testing.T) {
	for _, kind := range []string{"restore", "teardown"} {
		t.Run(kind, func(t *testing.T) {
			a := postReleaseApprovalFixture(t, kind)
			record := a.record
			record.PlanID = kind + "-" + record.PlanDocumentSHA256[:16]
			record.ApprovalSHA256 = ""
			var err error
			record.ApprovalSHA256, err = hashJSON(record)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(record)
			if err != nil {
				t.Fatal(err)
			}
			legacy, err := ParseDeploymentApproval(raw)
			if err != nil || !bytes.Equal(raw, legacy.JSON()) || legacy.Scope().EnvelopeSHA256 != record.ApprovalSHA256 {
				t.Fatal("historical consent rewritten", err)
			}
			if legacy.ValidAt(record.ValidUntil) {
				t.Fatal("historical consent lifetime extended")
			}
			if kind == "restore" {
				if _, err := legacy.ReviewedRestore(); err != nil {
					t.Fatal(err)
				}
			} else {
				if _, err := legacy.ReviewedTeardown(); err != nil {
					t.Fatal(err)
				}
			}
			clock := &coordinatorClock{now: record.ApprovedAt.Add(time.Second)}
			store, err := NewEnvironmentLockStore(NewMemoryControlStoreWithClock(clock.Now), legacy.Scope().Environment)
			if err != nil {
				t.Fatal(err)
			}
			probe := &deploymentLockProbe{EnvironmentLockStore: store}
			gate := &deploymentAdmissionProbe{clock: clock}
			holder := fixtureHolderV2()
			holder.Account = legacy.Scope().Account
			options := DeploymentAcquisitionOptions{Context: context.Background(), Approval: legacy, Holder: holder, Directory: fixtureStateDirectory(t), Store: probe, Revalidator: gate, CLIVersion: "v0.0.0-test"}
			manager, err := acquireApprovedDeploymentOwnership(options, clock.Now, nil)
			if err == nil || manager != nil || gate.calls != 0 || probe.creates != 0 || probe.swaps != 0 {
				t.Fatal("legacy consent used to acquire ownership", err)
			}
			// Rehashing a legacy envelope does not make any changed scope acceptable.
			record.ValidUntil = record.ValidUntil.Add(time.Second)
			record.ApprovalSHA256 = ""
			record.ApprovalSHA256, _ = hashJSON(record)
			changed, _ := json.Marshal(record)
			if _, err := ParseDeploymentApproval(changed); err == nil {
				t.Fatal("extended legacy consent imported")
			}
		})
	}
}
